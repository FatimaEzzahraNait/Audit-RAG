# Server Test Maintenance Record

Subject: Server-side CI test execution

Maintenance summary:

- The server-test job is no longer defined as an independent job.
- Server-side tests are included in the general unit-tests job.
- The current test command is npm test.
- The previous command npm run test:server:coverage has been retired.
- Coverage processing is performed by coverage-report.

The CI workflow therefore does not require a separate server-test job.

This maintenance record summarizes the consolidated test configuration.
