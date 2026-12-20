# aon-signin (vendored)

Copy of the Node module from the private repo `aon082910/aon-signin`, AoN Sign-In Spec 1.0.2
(tag `v1.0.2`, commit `e1d5e4d`). The rules (`S-SETUP-2`, `S-CSRF-4`, ...) are in that repo's
`SPEC.md`.

Files, byte for byte as in the tag:

- `node/*.js` and `node/package.json` -> this folder
- `conformance/cases.json` -> `testdata/cases.json`

Do not edit the code here. Fix it in aon-signin, then copy the module and `cases.json` in again
together: the tests fail on a `cases.json` from another version.

How SOP-Hub uses it:

- The TypeScript build compiles these files with `allowJs` (types come from the JSDoc comments).
  `signin.test.js` and `testdata/` are left out of the build (`backend/tsconfig.json`).
- `npm test` in `backend/` runs `signin.test.js`, so the shared conformance cases run with
  SOP-Hub's own tests.
- The dependencies (`@node-rs/argon2`, `bcryptjs`) are in `backend/package.json`. The
  `package.json` in this folder is kept only as the record of what the module needs.
- SOP-Hub's glue code is `backend/src/services/signin.ts`.
