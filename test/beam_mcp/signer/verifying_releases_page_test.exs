# SPDX-FileCopyrightText: 2026 Sudo Apt Holdings LLC
# SPDX-License-Identifier: Apache-2.0

defmodule BeamMCP.Signer.VerifyingReleasesPageTest do
  @moduledoc """
  The commands `docs/verifying-releases.md` gives a reader, run as written.
  """
  use ExUnit.Case, async: false

  alias BeamMCP.Signer.TestTmp

  @page "docs/verifying-releases.md"
  @package "beam_mcp_signer"
  # The blocks that check an attestation: build provenance twice, the SBOM, the signature.
  @kinds [:plain, :plain, :sbom, :signature]

  # A ref is a name. Every attestation check the page gives is held to the commit the checked
  # tag names as well, and takes that commit from the tag check in the same command, so no
  # block can be run with a commit nothing checked or with none; and the SBOM that is read
  # is the one bundle that was checked. A first cut of 1.0.2 held one command of four to the
  # commit and left the SBOM section verifying that some attestation passed and then
  # downloading every one; a second set `c` on a line of its own.
  test "every attestation check on the page is held to the tag's commit, and the SBOM read is the bundle checked" do
    page = File.read!(@page)

    commands =
      for [block] <- Regex.scan(~r/^```sh\n(?:(?!```)[^\n]*\n)*```$/m, page),
          [command] <-
            Regex.scan(
              ~r/^(?:[^\n]*\\\n)*[^\n]*gh attestation verify (?:[^\n]*\\\n)*[^\n]*/m,
              block
            ),
          do: command

    assert length(commands) >= 4

    # Each steps into the page's own directory first (see the test on where the blocks
    # run), and fetches what it checks before it takes the commit: the commit is still
    # taken in the same command, before the check.
    for command <- commands do
      assert command =~ ~r/\Acd "\$\{s:\?\}" && /, command
      [head, _] = String.split(command, "gh attestation verify", parts: 2)
      assert head =~ ~r/&& c=\$\(release_commit "\$v"\) (?:\\\n +)?&& /, command
      assert command =~ ~s(--source-ref "refs/tags/v${v}" --source-digest "$c"), command
    end

    refute page =~ "c=$(git rev-parse"

    [_before, sbom] = String.split(page, "\n## Software bill of materials\n")
    [sbom_block | _] = Regex.run(~r/^```sh\n(?:(?!```)[^\n]*\n)*```$/m, sbom)
    assert sbom_block =~ "gh attestation download"
    # Each downloaded bundle by itself, in turn; the file left after the loop is the one
    # that verified (a first cut read the first line alone: 0.5.0 answered NOT VERIFIED).
    assert sbom_block =~
             ~s(while IFS= read -r bundle; do printf '%s\\n' "$bundle" > sbom.bundle.jsonl;)

    assert sbom_block =~ ~s(&& break; rm -f sbom.bundle.jsonl; done < "sha256:${d}.jsonl")
    assert sbom_block =~ "&& [ -f sbom.bundle.jsonl ]"
    assert sbom_block =~ "--bundle sbom.bundle.jsonl"
    assert sbom_block =~ ~s(jq -r '.dsseEnvelope.payload' sbom.bundle.jsonl)

    {download, _} = :binary.match(sbom_block, "gh attestation download")
    {verify, _} = :binary.match(sbom_block, "gh attestation verify")
    {read, _} = :binary.match(sbom_block, "jq -r")
    assert download < verify and verify < read
  end

  # The blocks that check an attestation, run as written, under bash and under sh, with `gh`,
  # `curl` and `elixir` planted on the path and `release_commit` planted as a function, so
  # that each step can be made to fail by itself. A review of the first cut of 1.0.2 ran
  # them by hand and found four ways on: `c` set on a line of its own, so a tag that failed
  # left `gh` an empty `--source-digest`; the SBOM written out whether or not its bundle had
  # verified; the release signature loop left with `break`, whose status is 0; and nothing
  # said when there was no document to check at all.
  @tag :jq
  @tag timeout: 120_000
  test "the page's blocks, run: past a step that failed nothing is checked, written or called verified" do
    page = File.read!(@page)
    [_, type] = Regex.run(~r/^t=(\S+)$/m, page)

    blocks =
      for [block] <-
            Regex.scan(~r/^```sh\n((?:(?!```)[^\n]*\n)*)```$/m, page, capture: :all_but_first),
          block =~ ~s("$c"),
          block =~ "gh attestation",
          do: block

    kinds = Enum.map(blocks, &kind/1)
    assert Enum.sort(kinds) == @kinds

    for {block, kind} <- Enum.zip(blocks, kinds), shell <- ["bash", "sh"] do
      note = "#{shell}, #{kind}:\n#{block}"

      # The tag does not pass: no attestation is asked for or checked, nothing is written.
      no_tag = run_block(block, type, shell, tag: "no")
      assert no_tag.asked == [], note
      assert no_tag.checked == [], note
      assert no_tag.tool == [], note
      assert no_tag.documents == [], note
      refute no_tag.out =~ ~r/verified|SBOM is in/, note

      # It passes: every check is of the version the block names, on that version's tag ref,
      # at the commit the tag check printed.
      good = run_block(block, type, shell, [])
      assert [v | tool_release] = good.versions, note
      assert tool_release == if(kind == :signature, do: [good.tool_release], else: []), note
      assert good.checked != [], note

      for line <- good.checked do
        assert line =~ "gh attestation verify #{@package}-#{v}.tar ", note

        assert line =~ ~r/ --source-ref refs\/tags\/v#{v} --source-digest #{good.commit}( |$)/,
               note

        assert line =~
                 " --signer-workflow ScriptKittyOS/#{@package}/.github/workflows/provenance.yml",
               note
      end

      # It was started in a clone of the kind a fork could carry: a link under every name a
      # block writes, and a tool of its own. Nothing was written through the links, and the
      # clone's tool did not run (until 1.1.0 every block wrote its files there).
      assert good.through_links == [], note
      refute Enum.any?(good.ran, &(&1 =~ "the clone's")), note

      no_check = run_block(block, type, shell, verify: "no")
      assert no_check.tool == [], note
      assert no_check.documents == [], note

      case kind do
        :plain ->
          :ok

        :sbom ->
          assert no_tag.out =~ "v#{v}: NOT VERIFIED", note
          assert no_check.out =~ "v#{v}: NOT VERIFIED", note
          refute no_check.out =~ "SBOM is in", note

          none = run_block(block, type, shell, bundles: 0)
          assert none.checked == [] and none.documents == [], note
          assert none.out =~ "v#{v}: NOT VERIFIED", note

          # The document written is the predicate of the one bundle that was checked.
          assert good.out =~ "v#{v}: the SBOM is in #{@package}-#{v}.cdx.json", note
          refute good.out =~ "NOT VERIFIED", note
          assert [{name, document}] = good.documents, note
          assert name == "#{@package}-#{v}.cdx.json", note
          assert document =~ ~r/\A\{\s*"planted":\s*1\s*\}\s*\z/, note
          assert [checked] = good.checked
          assert checked =~ " --bundle sbom.bundle.jsonl ", note

          # None verifies: each of the three is checked by itself, none is read, none is left.
          assert length(no_check.checked) == 3, note
          refute no_check.bundle_left, note

          # The newest bundle is not this tag's (a manual run of the workflow made it, as for
          # 0.5.0): the next that verifies is the one read. A first cut read the first line
          # alone and answered NOT VERIFIED for a genuine release (measured).
          later = run_block(block, type, shell, verify: "first-no")
          assert later.out =~ "v#{v}: the SBOM is in #{@package}-#{v}.cdx.json", note
          refute later.out =~ "NOT VERIFIED", note
          assert [{_, document}] = later.documents, note
          assert document =~ ~r/\A\{\s*"planted":\s*2\s*\}\s*\z/, note
          assert length(later.checked) == 2, note

        :signature ->
          assert no_tag.out =~ "v#{v}: NOT VERIFIED", note
          assert no_check.out =~ "v#{v}: NOT VERIFIED", note

          # Three documents of the type (and one of another, which is not handed over):
          # each goes to the tool, as attested, for this package and this version.
          assert good.out =~ "v#{v}: 3 release signature document(s) verified", note
          refute good.out =~ "NOT VERIFIED", note
          assert length(good.tool) == 3, note

          for {line, i} <- Enum.with_index(good.tool, 1) do
            assert line =~
                     ~r{\Aelixir tools/release_signature\.exs verify /\S+/\.release-check\.test/#{@package}-#{Regex.escape(v)}\.tar /\S+/\.release-check\.test/signature-#{i}\.statement\.json --package #{@package} --version #{Regex.escape(v)} --attested\z},
                   note
          end

          # The tool that ran, and the keys beside it, are those of a commit whose tag
          # passed: not the ones checked out, which a branch, a fork cloned by mistake or
          # an edit can make anything (a review ran the block in such a clone, and the
          # tree's own script printed the verdict).
          # And it ran with the directory it was extracted into as the current one, not
          # the clone: Erlang looks for code in the current directory before its own
          # libraries, so run from the clone, a `crypto.beam` at the clone's root is loaded
          # and run by the tool before it checks anything (measured so; a last review).
          # The two files it is handed are the clone's, by their full paths.
          assert good.ran ==
                   List.duplicate(
                     "the tool at the checked commit, keys checked.pem, from the tool's directory, both files found, under the reader's home",
                     3
                   ),
                 note

          # That release's tag does not pass: nothing is checked and no tool is run.
          no_tool_tag = run_block(block, type, shell, tool_tag: "no")
          assert no_tool_tag.checked == [] and no_tool_tag.tool == [], note
          assert no_tool_tag.out =~ "v#{v}: NOT VERIFIED", note
          refute no_tool_tag.out =~ "verified\n", note

          # Its commit holds no tool: the one checked out is not run in its place.
          no_tool = run_block(block, type, shell, tool_commit: :without)
          assert no_tool.tool == [], note
          assert no_tool.out =~ "v#{v}: NOT VERIFIED", note
          refute no_tool.out =~ "verified\n", note

          # The tool refuses the second of three: the third is not read, and the verdict
          # is not a pass.
          second = run_block(block, type, shell, tool: "second")
          assert length(second.tool) == 2, note
          assert second.out =~ "v#{v}: NOT VERIFIED", note
          refute second.out =~ "verified\n", note

          # No document of the type is attested: that is not a pass either.
          none = run_block(block, type, shell, bundles: 0)
          assert none.tool == [], note
          assert none.out =~ "v#{v}: NOT VERIFIED", note
          refute none.out =~ "verified\n", note
      end
    end
  end

  # A reader pastes these blocks into the shell they type in. zsh's manual gives the option
  # INTERACTIVE_COMMENTS as "Allow comments even in interactive shells" and marks it set by
  # default in its ksh and sh emulations only, so zsh as itself allows none in a shell that
  # is typed into (read, zsh.sourceforge.io/Doc/Release/Options.html). What it then does
  # with a `#` and the words after it is not measured (no zsh on the seats that run this):
  # by the shell's grammar they are words of the command, and `w=1.0.2   # ...` would set
  # `w` for a command named `#` and not in the shell. So no block has a comment.
  test "no command block on the page carries a comment" do
    blocks =
      Regex.scan(~r/^```sh\n((?:(?!```)[^\n]*\n)*)```$/m, File.read!(@page),
        capture: :all_but_first
      )

    assert length(blocks) > 5

    for [block] <- blocks, line <- String.split(block, "\n") do
      refute line =~ ~r/(^|\s)#/, line
    end
  end

  # The signature block takes the tool and the keys from the release the page names as `w`.
  # A key that is deleted from `release-keys/` (see the page on a key believed compromised)
  # is gone for a reader of that block only once `w` names a release made after the
  # deletion, so `w` moves with every release: it is never older than the package this
  # page ships with.
  test "the release whose tool and keys the signature block runs is not older than this package" do
    assert [[_, w]] = Regex.scan(~r/^w=(\S+)$/m, File.read!(@page))
    assert Version.compare(w, Mix.Project.config()[:version]) != :lt, w
  end

  # The release tool installs a published signer, never this tree. Its pin, its lock and this
  # page name one version: a bump that moves one and not the others would install a version
  # nobody pinned, or tell the reader the wrong one.
  # Both pairs: each file named by its key's fingerprint, the page listing it. The standby pair
  # signs revocation lists and nothing else; `verify` reads only the top of release-keys/.
  test "release-keys/ and release-keys/standby/ each hold one pair, named and listed by fingerprint" do
    page = File.read!(@page)

    for dir <- ["release-keys", "release-keys/standby"] do
      keys =
        for path <- Path.wildcard(Path.join(dir, "*.pem")) do
          der =
            path
            |> File.read!()
            |> String.split("\n", trim: true)
            |> Enum.reject(&String.starts_with?(&1, "-----"))
            |> Enum.join()
            |> Base.decode64!()

          fp = :crypto.hash(:sha256, der) |> Base.encode16(case: :lower)

          [_, scheme, prefix] =
            Regex.run(~r/^([a-z0-9_]+)-([0-9a-f]{16})\.pem$/, Path.basename(path))

          assert String.starts_with?(fp, prefix), "#{path} is not named by its fingerprint #{fp}"
          assert page =~ fp, "#{@page} does not list #{path}'s fingerprint #{fp}"
          {scheme, byte_size(der)}
        end

      # ML-DSA-87's SubjectPublicKeyInfo is 2,614 bytes (RFC 9881), P-384's 120.
      assert Enum.sort(keys) == [{"ecdsa_p384_sha384", 120}, {"mldsa87", 2614}], dir
    end
  end

  test "the release tool's pinned signer is the one its lock holds and the page names" do
    script = File.read!("tools/release_signature.exs")

    [_, pinned] =
      Regex.run(~r/^Mix\.install\(\[\{:beam_mcp_signer, "== (\d+\.\d+\.\d+)"\}\],$/m, script)

    assert File.read!("tools/release_signature.lock") =~
             ~s("beam_mcp_signer": {:hex, :beam_mcp_signer, "#{pinned}")

    assert script =~ "# THE TOOL is beam_mcp_signer #{pinned} from hex.pm"
    assert File.read!(@page) =~ "The tool is this package's `#{pinned}` from hex.pm"
    assert Version.match?(pinned, "~> 1.0")
  end

  # Every `elixir` a block runs is the extracted tool, from the tool's own directory (the
  # block test above runs the first; the `statement` line further down is run by no test,
  # and this holds its shape).
  test "no block runs elixir with the clone as its directory" do
    lines =
      for [block] <-
            Regex.scan(~r/^```sh\n((?:(?!```)[^\n]*\n)*)```$/m, File.read!(@page),
              capture: :all_but_first
            ),
          line <- String.split(block, "\n"),
          line =~ ~r/\belixir\b/,
          do: String.trim(line)

    assert [verify, statement] = lines

    assert verify =~
             ~r/\A\(cd "\$tool" && elixir tools\/release_signature\.exs verify "\$s\//,
           verify

    # The `statement` line stands in a block of its own, which a reader may run in a shell
    # where `tool` was never set: `cd ""` stays where it is (bash and dash, measured), and
    # the tool of the clone would run. `${tool:?}` ends the line there instead. A first cut
    # of this test took either spelling on either line.
    assert statement =~
             ~r/\A\(cd "\$\{tool:\?\}" && elixir tools\/release_signature\.exs statement "\$\{s:\?\}\//,
           statement
  end

  # Every run of the signature block that gets as far as the tool makes a directory under
  # the reader's home, whatever its verdict, and the page gives one command that removes
  # them all.
  # The two spellings are held together here: a first cut removed the last one alone.
  test "the directories the blocks make are the ones the page says to remove" do
    page = File.read!(@page)
    assert page =~ ~S[s=$(mktemp -d "$HOME/.release-check.XXXXXX") && cd "$s"]
    assert page =~ ~S[tool=$(mktemp -d "${s:?}/tool.XXXXXX")]
    assert page =~ ~S[`rm -rf "$HOME"/.release-check.*`]
    refute page =~ ~S[rm -r "${tool:?}"]
  end

  # Every block runs in the directory the first one made, and reads only the repository the
  # tag block made there: a clone the reader has (a fork, another branch, a tree someone else
  # wrote to) is not where any block writes, and its `.git/config`, which git obeys for any
  # command run in it, is never read. So every command line of a block, outside a function's
  # body and a line's continuation, steps into `$s` first, or into the tool's directory, and
  # every git command names its repository. One line is let be: the tag check's verdict,
  # which writes nothing and reads only the page's repository.
  test "every block steps into the directory the first one made, and git reads only the page's repository" do
    blocks =
      Regex.scan(~r/^```sh\n((?:(?!```)[^\n]*\n)*)```$/m, File.read!(@page),
        capture: :all_but_first
      )

    commands =
      for [block] <- blocks,
          {line, continued?, in_function?} <- lines_of(block),
          not continued?,
          not in_function?,
          not (line =~ ~r/\A[a-z]+=('[^']*'|"\$\{s:\?\}\/repo"|[^\s$'"]*)\z/),
          not (line =~ ~r/\A[a-z_]+\(\) \{\z/),
          not String.starts_with?(line, ~S[c=$(release_commit "$v") && echo "v${v}: signed]),
          do: line

    assert length(commands) >= 8

    for line <- commands do
      assert line =~
               ~r/\A(cd "\$\{s:\?\}" && |\(cd "\$\{tool:\?\}" && |s=\$\(mktemp -d "\$HOME\/\.release-check\.XXXXXX"\) && cd "\$s"(\z| ))/,
             line
    end

    for [block] <- blocks,
        line <- String.split(block, "\n"),
        [_, word] <- Regex.scan(~r/\bgit (\S+)/, line) do
      assert word == "-C" or line =~ ~r/git init -q "\$r"/, line
    end
  end

  # Each line of a block, with whether it continues the line before and whether it lies in a
  # function's body.
  defp lines_of(block) do
    {lines, _, _} =
      block
      |> String.split("\n", trim: true)
      |> Enum.reduce({[], false, false}, fn line, {acc, continued?, in_function?} ->
        opens? = line =~ ~r/\A[a-z_]+\(\) \{\z/
        closes? = line == "}"
        entry = {line, continued?, in_function?}
        {[entry | acc], String.ends_with?(line, "\\"), (in_function? or opens?) and not closes?}
      end)

    Enum.reverse(lines)
  end

  # The rebuild blocks, run as written, under bash and under sh: the tree built and the
  # script that builds it are the commit the tag check printed, checked out in the page's
  # own repository, and nothing in the clone the reader started from is run or written.
  # Until 1.1.0 the block ran `tools/release_tarball.sh` as the clone had it (a review ran
  # it in a clone whose script differed, and that script built the tarball).
  test "the page's rebuild blocks, run: the checked commit's script builds, from the page's repository" do
    blocks =
      for [block] <-
            Regex.scan(~r/^```sh\n((?:(?!```)[^\n]*\n)*)```$/m, File.read!(@page),
              capture: :all_but_first
            ),
          block =~ "release_tarball.sh",
          block =~ ~s("$c"),
          do: block

    assert length(blocks) == 2

    for block <- blocks, shell <- ["bash", "sh"] do
      note = "#{shell}:\n#{block}"

      v =
        case Regex.run(~r/^v=(\S+)$/m, block) do
          [_, v] -> v
          nil -> "9.9.9"
        end

      hex =
        case Regex.run(~r/RELEASE_HEX=(\S+)/, block) do
          [_, hex] -> hex
          nil -> ""
        end

      good = run_rebuild(block, shell, tag: "ok")

      assert good.scripts == [
               "the checked commit's script: #{good.commit} #{good.s}/rebuilt-#{v}.tar, from the page's repository, RELEASE_HEX=#{hex}"
             ],
             note

      if hex != "" do
        # Into a MIX_HOME of the page's own: a version manager keeps one Hex for each
        # Elixir, and a first cut replaced the reader's (measured, asdf).
        assert good.mix == [
                 "mix local.hex #{hex} --force, in the page's repository, MIX_HOME in the page's directory"
               ],
               note
      else
        assert good.mix == [], note
      end

      assert good.through_links == [], note

      none = run_rebuild(block, shell, tag: "no")
      assert none.scripts == [] and none.mix == [], note
      assert none.through_links == [], note
    end
  end

  defp run_rebuild(block, shell, opts) do
    dir = TestTmp.dir!("page-rebuild")
    s = Path.join([dir, "home", ".release-check.test"])
    r = Path.join(s, "repo")
    for sub <- ["bin", "work", "victim"], do: File.mkdir_p!(Path.join(dir, sub))
    File.mkdir_p!(r)
    on_exit(fn -> File.rm_rf!(dir) end)

    script = fn who ->
      "#!/bin/sh\necho \"#{who}: $1 $2, from $(if [ \"$(pwd -P)\" = \"$(cd \"$REPO\" && pwd -P)\" ]; then echo \"the page's repository\"; else pwd -P; fi), RELEASE_HEX=${RELEASE_HEX:-}\" >> \"$LOG\"\n"
    end

    git = fn args ->
      {out, 0} =
        System.cmd(
          "git",
          ["-c", "user.name=p", "-c", "user.email=p@example.invalid"] ++
            ["-c", "commit.gpgsign=false", "-c", "core.hooksPath=/dev/null"] ++ args,
          cd: r,
          stderr_to_stdout: true,
          env: [
            {"GIT_CONFIG_GLOBAL", "/dev/null"},
            {"GIT_CONFIG_SYSTEM", "/dev/null"},
            {"GIT_CEILING_DIRECTORIES", dir}
          ]
        )

      String.trim(out)
    end

    tool = Path.join([r, "tools", "release_tarball.sh"])
    git.(["init", "-q", "."])
    File.mkdir_p!(Path.dirname(tool))
    File.write!(tool, script.("the checked commit's script"))
    File.chmod!(tool, 0o755)
    git.(["add", "-A"])
    git.(["commit", "-q", "-m", "checked"])
    commit = git.(["rev-parse", "HEAD"])
    File.write!(tool, script.("HEAD's script"))
    git.(["commit", "-q", "-am", "head"])

    # The clone the reader starts from: its own script, and a link under the name the block
    # writes.
    clone_tool = Path.join([dir, "work", "tools", "release_tarball.sh"])
    File.mkdir_p!(Path.dirname(clone_tool))
    File.write!(clone_tool, script.("the clone's script"))
    File.chmod!(clone_tool, 0o755)

    for name <- ["rebuilt-9.9.9.tar", "rebuilt-0.5.0.tar"],
        do: File.ln_s!(Path.join([dir, "victim", name]), Path.join([dir, "work", name]))

    File.write!(Path.join([dir, "bin", "mix"]), ~S"""
    #!/bin/sh
    if [ "$(pwd -P)" = "$(cd "$REPO" && pwd -P)" ]; then w="the page's repository"; else w=$(pwd -P); fi
    case "${MIX_HOME:-}" in "$HOME"/.release-check.test/*) m="MIX_HOME in the page's directory" ;; *) m="MIX_HOME ${MIX_HOME:-unset}" ;; esac
    echo "mix $*, in $w, $m" >> "$LOG"
    """)

    File.chmod!(Path.join([dir, "bin", "mix"]), 0o755)
    File.write!(Path.join(dir, "block.sh"), block)

    harness = ~S"""
    cd "$1/work" || exit 2
    PATH="$1/bin:$PATH"; LOG="$1/log"; HOME="$1/home"; GIT_CEILING_DIRECTORIES="$1"
    GIT_CONFIG_GLOBAL=/dev/null; GIT_CONFIG_SYSTEM=/dev/null
    export PATH LOG HOME GIT_CEILING_DIRECTORIES GIT_CONFIG_GLOBAL GIT_CONFIG_SYSTEM REPO
    : > "$LOG"
    v=9.9.9
    s="$HOME/.release-check.test"; r="$s/repo"
    release_commit() { [ "$TAG" = ok ] && echo "$COMMIT"; }
    . "$1/block.sh" > "$1/out" 2>&1
    exit 0
    """

    env = [{"TAG", opts[:tag]}, {"COMMIT", commit}, {"REPO", r}]
    {_, 0} = System.cmd(shell, ["-c", harness, shell, dir], env: env, stderr_to_stdout: true)
    log = dir |> Path.join("log") |> File.read!() |> String.split("\n", trim: true)

    %{
      s: s,
      commit: commit,
      scripts: Enum.filter(log, &(&1 =~ "script:")),
      mix: Enum.filter(log, &String.starts_with?(&1, "mix ")),
      through_links: File.ls!(Path.join(dir, "victim"))
    }
  end

  defp kind(block) do
    cond do
      block =~ "gh attestation download" -> :sbom
      block =~ "signatures_checked" -> :signature
      true -> :plain
    end
  end

  defp tool_release(block) do
    case Regex.run(~r/^w=(\S+)/m, block) do
      [_, release] -> release
      nil -> "none"
    end
  end

  # What the planted commands are told: every one passes unless an option names it.
  defp planted(opts, {without, checked}) do
    opts = Keyword.merge([tag: "ok", verify: "ok", tool: "ok", bundles: 3, tool_tag: "ok"], opts)

    [
      {"TAG", opts[:tag]},
      {"VERIFY", opts[:verify]},
      {"TOOL", opts[:tool]},
      {"BUNDLES", to_string(opts[:bundles])},
      {"TOOL_TAG", opts[:tool_tag]},
      {"TOOL_COMMIT", if(opts[:tool_commit] == :without, do: without, else: checked)}
    ]
  end

  # A clone in `dir/work` of three commits: one with no tool, one whose tool and key are
  # "checked", and HEAD with its own; then an edited tool and one more key in the working
  # tree. Answers the first two commits.
  defp planted_clone(dir, work) do
    git = fn args ->
      {out, 0} =
        System.cmd(
          "git",
          ["-c", "user.name=p", "-c", "user.email=p@example.invalid"] ++
            ["-c", "commit.gpgsign=false", "-c", "core.hooksPath=/dev/null"] ++ args,
          cd: work,
          stderr_to_stdout: true,
          env: [
            {"GIT_CONFIG_GLOBAL", "/dev/null"},
            {"GIT_CONFIG_SYSTEM", "/dev/null"},
            {"GIT_CEILING_DIRECTORIES", dir}
          ]
        )

      String.trim(out)
    end

    tree = fn tool, key ->
      for {path, text} <- [
            {"tools/release_signature.exs", tool <> "\n"},
            {"tools/release_signature.lock", "lock\n"},
            {"release-keys/#{key}.pem", "key\n"}
          ] do
        File.mkdir_p!(Path.dirname(Path.join(work, path)))
        File.write!(Path.join(work, path), text)
      end
    end

    committed = fn message ->
      git.(["add", "-A"])
      git.(["commit", "-q", "-m", message])
      git.(["rev-parse", "HEAD"])
    end

    git.(["init", "-q", "."])
    File.write!(Path.join(work, "README"), "no tool yet\n")
    without = committed.("no tool")
    tree.("the tool at the checked commit", "checked")
    File.rm!(Path.join(work, "README"))
    checked = committed.("checked")
    File.rm!(Path.join(work, "release-keys/checked.pem"))
    tree.("the tool at HEAD", "head")
    committed.("head")
    tree.("the tool in the working tree", "untracked")

    {without, checked}
  end

  # One block, sourced by `shell` in a directory of its own. `tag: "no"` makes the planted
  # `release_commit` fail, `verify: "no"` makes `gh attestation verify` fail, `tool:` is
  # "second" (the planted `elixir` refuses its second call) and `bundles:` is how many
  # attestations of the type the planted `gh` hands back; `verify: "first-no"` fails the
  # check of the first of them alone. The directory is a clone of three
  # commits: one with no tool, one whose tool and key are "checked", and HEAD, whose tool
  # and key are its own; the working tree has an edited tool and one more key. The block's
  # `w` names the release whose tool it runs: `tool_tag: "no"` fails that tag's check, and
  # `tool_commit: :without` has it name the commit with no tool.
  defp run_block(block, type, shell, opts) do
    dir = TestTmp.dir!("page-block")
    s = Path.join([dir, "home", ".release-check.test"])
    for sub <- ["bin", "work", "victim"], do: File.mkdir_p!(Path.join(dir, sub))
    File.mkdir_p!(Path.join(s, "repo"))
    on_exit(fn -> File.rm_rf!(dir) end)

    # The clone the reader starts from, of the kind a fork could carry: a tool of its own, and
    # a link under every name a block writes.
    File.mkdir_p!(Path.join([dir, "work", "tools"]))
    File.write!(Path.join([dir, "work", "tools", "release_signature.exs"]), "the clone's tool\n")
    File.mkdir_p!(Path.join([dir, "work", "release-keys"]))

    for name <-
          ["#{@package}-9.9.9.tar", "#{@package}-9.9.9.cdx.json", "sbom.bundle.jsonl"] ++
            ["signature.bundle.jsonl", "signature-1.statement.json", "statement.txt"],
        do: File.ln_s!(Path.join([dir, "victim", name]), Path.join([dir, "work", name]))

    commit = "0123456789abcdef0123456789abcdef01234567"
    tool_release = tool_release(block)

    # Bundles told apart by their predicate ({"planted": n}), so a check can fail for one.
    bundle = fn predicate_type, n ->
      statement = ~s({"predicateType":"#{predicate_type}","predicate":{"planted":#{n}}})
      ~s({"dsseEnvelope":{"payload":"#{Base.encode64(statement)}"}}\n)
    end

    for n <- 1..5, do: File.write!(Path.join(dir, "bundle-#{n}"), bundle.(type, n))
    File.write!(Path.join(dir, "other"), bundle.("https://example.invalid/another-type", 1))
    File.write!(Path.join(dir, "block.sh"), block)

    stubs = %{
      "gh" => ~S"""
      #!/bin/sh
      echo "gh $*" >> "$LOG"
      bundles() { n=0; while [ "$n" -lt "$BUNDLES" ]; do n=$((n + 1)); cat "$PLANT/bundle-$n"; done; }
      bundle_arg() { prev=; for a; do [ "$prev" = --bundle ] && echo "$a"; prev=$a; done; }
      case "$1 $2" in
        "attestation verify")
          case "$VERIFY" in
            ok) exit 0 ;;
            first-no) b=$(bundle_arg "$@"); [ -n "$b" ] && ! cmp -s "$b" "$PLANT/bundle-1" ;;
            *) exit 1 ;;
          esac ;;
        "attestation download") [ "$BUNDLES" -gt 0 ] && bundles > "sha256:$(sha256sum "$3" | cut -d' ' -f1).jsonl" ;;
        api\ *) bundles; cat "$PLANT/other" ;;
        *) exit 2 ;;
      esac
      """,
      "curl" => ~S"""
      #!/bin/sh
      echo "curl $*" >> "$LOG"
      for a; do last=$a; done
      printf 'planted\n' > "${last##*/}"
      """,
      # It reads its standard input to the end, as the VM did on OTP 27: a loop that hands
      # it the list of bundles loses the rest of them.
      "elixir" => ~S"""
      #!/bin/sh
      cat > /dev/null
      echo "elixir $*" >> "$LOG"
      if [ -e .git ]; then from="the clone"; elif [ -f tools/release_signature.exs ]; then from="the tool's directory"; else from="elsewhere"; fi
      if [ -f "$3" ] && [ -f "$4" ]; then found="both files found"; else found="a file not found"; fi
      home=$(cd "$HOME" && pwd -P)
      case "$(pwd -P)" in "$home"/.release-check.*) where="under the reader's home" ;; *) where="outside the reader's home" ;; esac
      echo "ran $(cat "$1"), keys $(ls "$(dirname "$1")/../release-keys" | tr '\n' ' ' | sed 's/ $//'), from $from, $found, $where" >> "$LOG"
      n=$(($(cat "$PLANT/calls" 2>/dev/null || echo 0) + 1)); echo "$n" > "$PLANT/calls"
      case "$TOOL" in ok) exit 0 ;; second) [ "$n" -ne 2 ] ;; *) exit 1 ;; esac
      """
    }

    for {name, text} <- stubs do
      path = Path.join([dir, "bin", name])
      File.write!(path, text)
      File.chmod!(path, 0o755)
    end

    harness = ~S"""
    cd "$1/work" || exit 2
    PATH="$1/bin:$PATH"; LOG="$1/log"; PLANT="$1"; GIT_CEILING_DIRECTORIES="$1"; HOME="$1/home"
    export PATH LOG PLANT GIT_CEILING_DIRECTORIES HOME
    : > "$LOG"
    v=9.9.9
    s="$HOME/.release-check.test"; r="$s/repo"
    release_commit() {
      echo "release_commit $1" >> "$LOG"
      if [ "$1" = "$TOOL_RELEASE" ]; then [ "$TOOL_TAG" = ok ] && echo "$TOOL_COMMIT"
      else [ "$TAG" = ok ] && echo "$COMMIT"; fi
    }
    . "$1/block.sh"
    exit 0
    """

    env = [
      {"COMMIT", commit},
      {"TOOL_RELEASE", tool_release}
      | planted(opts, planted_clone(dir, Path.join(s, "repo")))
    ]

    # The tarball an earlier block fetched: gh names its download by the tarball's digest.
    File.write!(Path.join(s, "#{@package}-9.9.9.tar"), "planted\n")
    {out, 0} = System.cmd(shell, ["-c", harness, shell, dir], env: env, stderr_to_stdout: true)
    log = dir |> Path.join("log") |> File.read!() |> String.split("\n", trim: true)

    %{
      out: out,
      commit: commit,
      versions: for("release_commit " <> v <- log, uniq: true, do: v),
      asked: Enum.filter(log, &String.starts_with?(&1, "gh attestation download ")),
      checked: Enum.filter(log, &String.starts_with?(&1, "gh attestation verify ")),
      tool: Enum.filter(log, &String.starts_with?(&1, "elixir ")),
      ran: for("ran " <> what <- log, do: what),
      bundle_left: File.exists?(Path.join(s, "sbom.bundle.jsonl")),
      through_links: File.ls!(Path.join(dir, "victim")),
      tool_release: tool_release,
      documents:
        for(
          name <- File.ls!(s),
          name =~ ~r/\.cdx\.json$/,
          do: {name, File.read!(Path.join(s, name))}
        )
    }
  end

  # The page's tag check is run here, as written, on tags planted in a scratch repository
  # under keys made for the test. Until 1.0.2 no test ran it, and a review of the candidate
  # found two ways through it by hand: a ref pointed at another release's signed tag object
  # (the object's own name was never read), and a tag carrying two signatures, where one key
  # gave GOODSIG and the named key, revoked, gave VALIDSIG. The check is a function that
  # prints the tag's commit when the tag passes and nothing when it does not, and each line
  # below says which it printed: what every later block hands `gh` as `--source-digest`.
  @tag :gpg
  @tag timeout: 120_000
  test "the page's tag check, run: one good signature by the named key, on a tag that names the release" do
    page = File.read!(@page)

    assert [check] =
             Regex.run(
               ~r/^release_commit\(\) \{[^\n]*\n(?:  [^\n]*\n)+\}\nc=\$\(release_commit "\$v"\) && echo [^\n]*\n/m,
               page
             )

    assert check =~ "NOT VERIFIED"

    # Under bash and under sh, as the blocks that call it are: the page says so, and a
    # last review found this one run under bash alone.
    for shell <- ["bash", "sh"] do
      dir = TestTmp.dir!("tag-check")
      File.mkdir_p!(dir)
      on_exit(fn -> File.rm_rf!(dir) end)
      File.write!(Path.join(dir, "check.sh"), check)

      script = ~S"""
      set -u
      cd "$1" || exit 2
      export GNUPGHOME="$1/g" GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_SYSTEM=/dev/null
      mkdir -m 700 "$GNUPGHOME"
      key() {
        gpg --batch --quiet --passphrase '' --quick-generate-key "$1 <$2>" ed25519 sign never >/dev/null 2>&1
        gpg --batch --with-colons --list-keys "<$2>" 2>/dev/null | awk -F: '$1=="fpr"{print $10; exit}'
      }
      f=$(key Release release@example.invalid); b=$(key Other other@example.invalid)
      g1=$(key New new@example.invalid); g2=$(key Spare spare@example.invalid)
      [ -n "$f" ] && [ -n "$b" ] && [ -n "$g1" ] && [ -n "$g2" ] || { echo "no keys"; exit 2; }
      g="$g1|$g2"
      printf '#!/bin/sh\nexec gpg -u %s "$@"\n' "$b" > "$1/two"; chmod +x "$1/two"
      git init -q r >/dev/null 2>&1 && cd r || exit 2
      r=$PWD
      git config user.name probe; git config user.email probe@example.invalid
      printf 'defmodule M do\n  def project do\n    [\n      app: :beam_mcp_signer,\n    ]\n  end\nend\n' > mix.exs
      git add mix.exs; git commit -q -m one
      git -c user.signingkey="$f" tag -s -m v1.0.1 v1.0.1 >/dev/null 2>&1 || { echo "no signed tag"; exit 2; }
      git commit -q --allow-empty -m two
      git update-ref refs/tags/v1.0.2 "$(git rev-parse refs/tags/v1.0.1)"
      git tag v1.0.3
      git tag -a -m v1.0.4 v1.0.4
      git -c user.signingkey="$b" tag -s -m v1.0.5 v1.0.5 >/dev/null 2>&1
      git -c gpg.program="$1/two" -c user.signingkey="$f" tag -s -m v1.0.6 v1.0.6 >/dev/null 2>&1
      git branch v1.0.7 >/dev/null 2>&1
      git -c user.signingkey="$g1" tag -s -m v1.1.0 v1.1.0 >/dev/null 2>&1
      git -c user.signingkey="$g2" tag -s -m v1.1.1 v1.1.1 >/dev/null 2>&1
      git -c user.signingkey="$f" tag -s -m v1.1.2 v1.1.2 >/dev/null 2>&1
      git -c user.signingkey="$g1" tag -s -m v1.0.10 v1.0.10 >/dev/null 2>&1
      sed -i 's/app: :beam_mcp_signer,/app: :beam_mcp,/' mix.exs; git commit -q -am sibling
      git -c user.signingkey="$f" tag -s -m v1.0.9 v1.0.9 >/dev/null 2>&1
      run() {
        v=$1
        (
          c=unset
          . "$3/check.sh" > "$3/out" 2>/dev/null
          t=$(git rev-parse -q --verify "refs/tags/v$v^{commit}" 2>/dev/null)
          if [ -z "$c" ]; then k=none; elif [ "$c" = "$t" ]; then k="the tag's"; else k=another; fi
          echo "$2 $(tail -1 "$3/out"), commit: $k"
        )
      }
      for n in 1 2 3 4 5 6 7 8 9; do run "1.0.$n" "before" "$1"; done
      for v in 1.1.0 1.1.1 1.1.2 1.0.10; do run "$v" "before" "$1"; done
      ( g=; run 1.1.0 "no key named" "$1" )
      sed 's/^:-----BEGIN/-----BEGIN/' "$GNUPGHOME/openpgp-revocs.d/$f.rev" | gpg --batch --quiet --import >/dev/null 2>&1
      ( f=; run 1.0.1 "no key named" "$1" )
      for n in 1 6; do run "1.0.$n" "revoked" "$1"; done
      gpgconf --kill gpg-agent >/dev/null 2>&1
      exit 0
      """

      {out, 0} = System.cmd(shell, ["-c", script, shell, dir], stderr_to_stdout: true)
      lines = String.split(out, "\n", trim: true)

      assert lines == [
               "before v1.0.1: signed by its key above, commit: the tag's",
               # A ref pointed at the signed tag object of v1.0.1.
               "before v1.0.2: NOT VERIFIED, commit: none",
               # A tag that is no object, one that is not signed, one signed by another key.
               "before v1.0.3: NOT VERIFIED, commit: none",
               "before v1.0.4: NOT VERIFIED, commit: none",
               "before v1.0.5: NOT VERIFIED, commit: none",
               # Two signatures, the named key's among them.
               "before v1.0.6: NOT VERIFIED, commit: none",
               # A branch of the name, and no tag at all.
               "before v1.0.7: NOT VERIFIED, commit: none",
               "before v1.0.8: NOT VERIFIED, commit: none",
               # A tag this key signed, under this name, on the other package's tree: the two
               # repositories' tags are signed by one key and named alike.
               "before v1.0.9: NOT VERIFIED, commit: none",
               # From 1.1.0 either of the two keys in `g` signs, and only they: the old key
               # cannot sign a new release, nor a new key an old one.
               "before v1.1.0: signed by its key above, commit: the tag's",
               "before v1.1.1: signed by its key above, commit: the tag's",
               "before v1.1.2: NOT VERIFIED, commit: none",
               "before v1.0.10: NOT VERIFIED, commit: none",
               # The reader's shell holds no fingerprint in `g`.
               "no key named v1.1.0: NOT VERIFIED, commit: none",
               # The reader's shell holds no fingerprint in `f`.
               "no key named v1.0.1: NOT VERIFIED, commit: none",
               # The named key revoked: its own tag, and the tag it signed beside another key.
               "revoked v1.0.1: NOT VERIFIED, commit: none",
               "revoked v1.0.6: NOT VERIFIED, commit: none"
             ],
             "#{shell}: #{out}"
    end
  end
end
