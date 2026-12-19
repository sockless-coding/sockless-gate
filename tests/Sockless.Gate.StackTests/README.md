# Checks of the whole stack

These start the real installation from `deploy/` in Docker, with CrowdSec, a test certificate authority, Keycloak and a Samba domain controller, and use it like a browser and like visitors from outside. They find what `dotnet test` in the root folder can't: mistakes in the files in `deploy/`, and surprises in Traefik, CrowdSec and their plugins.

```
dotnet test --project tests/Sockless.Gate.StackTests
```

Run them after changing anything in `deploy/`, after raising a version there, and before a release. They need Docker with Compose, Git (on Windows with Git Bash) and the internet, and take several minutes. They don't touch a real installation or the one from `run.bat`.

- The installation is a copy in `.local/stack-checks`, and is removed at the end. Its logs stay in `.local/stack-checks.log`.
- To look around afterwards, set `KEEP_STACK=1`. The next run removes it.
- Two Docker networks use public address ranges (`130.237.28.0/28` and `12.0.0.0/28`), so that visitors have real countries. The real owners of those addresses can't be reached from Docker meanwhile.
- `Stack.cs` stops with a message when a text it replaces in `deploy/` has changed.
