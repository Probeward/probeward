## What and why

<!-- What changes, and the reason. Link the issue if there is one. -->

## How it was checked

<!-- What you ran. `just ci` is the expected answer. Say what could not be verified. -->

## Checklist

- [ ] `just ci` passes (formatting, clippy, tests, UI checks, `just docs-check`)
- [ ] A change to alerting behaviour comes with its scenario test
- [ ] No test was weakened, skipped or deleted
- [ ] Documentation is updated where behaviour changed
- [ ] New fixtures are scrubbed: no credentials, serial numbers, real names or real addresses
- [ ] Every commit is signed off (`git commit -s`)
