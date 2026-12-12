# Contributing

Open a change around one policy construct. Describe the accepted source fields, the proposed target semantics, when the tool must reject the input, and the scope affected. Put a synthetic fixture in tests, show the resulting policy or object, and include at least one example that must fail. Confirm that the original worked example and offline preview still pass. If a live firewall is needed to demonstrate behaviour, summarize the lab result in words; never submit its configuration or traffic logs.

Run `python -m unittest discover -s tests -v` and the [offline example](examples/README.md). For a new file, add its exact path to the allowlist in `.gitignore`; if the file is outside the supported patterns, update `tools/check_public.py` as well. Update the [support matrix](docs/SUPPORT.md) and the relevant operator instructions.

Stage the intended changes, check `git diff --cached`, and run `python tools/check_public.py` on the staged files. Keep issues, pull requests and commit messages free of client or employer data. The toolkit uses only the Python standard library. Tests must not require device access or credentials.
