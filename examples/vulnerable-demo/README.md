# vulnerable-demo

A tiny project that is **intentionally insecure**, so you can see Scan-SIP produce real findings in
under two minutes.

> Everything here is fake. The "secrets" are random strings that do not belong to any account, and
> none of this code is meant to be run. Do not copy it into a real project.

## Try it

```bash
mkdir -p ~/scan-workspace
cp -R examples/vulnerable-demo ~/scan-workspace/vulnerable-demo
```

Then in the Scan-SIP dashboard: **Projects → Add project → `vulnerable-demo` → Start scan**.

With Semgrep and Gitleaks installed you should see findings for: `eval()` on user input, shell
command injection (`shell=True`), SQL built by string concatenation, weak hashing (MD5), an unsafe
`yaml.load`, and hardcoded credentials, plus to-do and fix-me comment markers reported by the
engineering engine. Exact findings depend on the Semgrep ruleset and version. Without the scanners
the scan finishes as *completed with errors* and says which engines were unavailable.
