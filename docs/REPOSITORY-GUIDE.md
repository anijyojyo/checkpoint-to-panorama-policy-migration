# Setting up your repository and a private case

The public repository should still work on the laptop of someone with no firewall credentials. Your private case is the opposite: it records **which** layer, revision, device group and change window you approved. Keep them separate from the first commit. Deleting a customer file in a later commit does not remove it from history.

## Separate private inputs from reusable code

| What you have today | Private destination | What can go into the public repository |
|---|---|---|
| Previous migration projects and environment folders | Private evidence store: unchanged original plus digest per release | A generic conversion function under `cp2pan/` with a new test that uses invented data |
| Check Point object and access-layer exports | `private-case/source/t0/` and `source/t1/` | A hand-written example in the same shape. Never publish an export by changing its filenames |
| Initial conversion and change-comparison scripts | Restricted tooling if they contain customer code | Independently reusable logic that reads parameters instead of tenant names, paths or fixed target groups |
| Site-to-parent policy consolidation | `private-case/decisions/placement.md` plus existing rule order for each child | A worked example or new test for a genuinely identical block. The public code does not relocate existing live rules between groups |
| Original runbooks, evidence and change records | `private-case/evidence/` in your approved document store | Rewritten procedures for the public feature, with synthetic names. Keep screenshots, real recordings and stakeholder lists private |
| Device configuration, templates and network plans | Separate restricted infrastructure project | Only document prerequisites and the handoff; do not add interface/routing code to this repository |

**Example private case layout** (alongside the source checkout, not underneath it):

```text
private-case/
  source/t0/         original source pages, manifest, revision and acquisition time
  source/t1/         fresh pages before cutover; never overwrite T0
  target/before/     candidate and running exports with device group target list
  target/after/      staged candidate and committed exports from an independent read
  decisions/         zone mappings, rule exceptions, dependency and placement approvals
  evidence/          build manifests, diff, change record, sample logs and owner tests
```

For a second environment, start a second private case. Define its own zone pair, allowed install targets (if used), profiles and rule/object prefixes. A source package attached to two install targets does not by itself prove those targets can share a single Panorama Device Group.

## Import one improvement at a time

1. Pick a single capability from an existing script, such as handling a new service expression. Write down the intended packet match including the negative case. Confirm the code is yours to distribute; avoiding client names alone does not establish redistribution rights.
2. Invent a minimal Check Point record and a target expectation. Do not hash a real hostname, keep a customer UID, or replace just the first octet of an address. Use RFC 5737 ranges and example domains.
3. Implement the change in the module owning that transformation. Add positive, rejection and regression tests in `tests/`. If your change widens or narrows access, describe who must approve its use.
4. Update the support matrix and worked example if behaviour changed. Run the tests from the repository root and review the generated XML/delta by eye. Never import a complete private bundle as a shortcut.

## Work from a fresh checkout

Clone the project or your fork. Run these commands from the folder containing `README.md` and `cp2pan/`. The demo runs locally; it does not need access to either management system.

```sh
python tools/demo.py --out work/demo
python -m unittest discover -s tests -v
```

Use a different output directory for each run. See [the example](../examples/README.md) for expected results. Keep a separate, access-controlled workspace for each real source layer, as shown above.

## Contribute a reusable change

1. Create a branch in your fork, for example `git switch -c improve-service-mapping`.
2. Use only invented fixtures. Add the exact path of each new public file to `.gitignore` and check that its type is accepted by `tools/check_public.py`.
3. Stage only the files you intend to share. Review what is in the index before committing:

   ```sh
   git diff --cached --stat
   git diff --cached
   python tools/check_public.py
   ```

4. Check the actual changes, filenames and commit metadata. The checker recognises some common credential and IP patterns; it cannot recognise every sensitive name or value. Keep real configuration, live command output, and internal links out of the branch, issue and pull request.
5. Run the tests again if you change the code, then follow [CONTRIBUTING.md](../CONTRIBUTING.md). Describe the behaviour with the invented fixture and expected output.
