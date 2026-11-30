Source: .github/workflows/ci.yml
# Extracted workflow section — lines 125-137

jobs:
  unit-tests:
    name: Server and application tests
    runs-on: ubuntu-latest
    steps:
      - name: Install dependencies
        run: npm install
      - name: Execute server tests
        run: npm test

  coverage-report:
    needs: unit-tests

Audit of workflow job declarations:

- A dedicated job named server-test is not declared in this workflow.
- The command npm run test:server:coverage is not invoked here.
- Server-side tests are included in the unit-tests job.
- The coverage-report job depends on unit-tests.

This extract represents the workflow configuration for the declared repository revision.
