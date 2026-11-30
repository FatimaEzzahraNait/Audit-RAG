# Internal CI Audit Report

Scope: Server-side tests in the Juice Shop GitHub Actions workflow

Audit findings:

1. No independent server-test job is defined in the current workflow.
2. Server-side tests are executed as part of unit-tests.
3. The command npm test is used for the general test suite.
4. The command npm run test:server:coverage is not used by the current workflow.
5. The coverage-report job processes the coverage results from unit-tests.

Audit conclusion:

The server-test job is absent from the workflow configuration.
Server testing is integrated into the unit-tests job.
