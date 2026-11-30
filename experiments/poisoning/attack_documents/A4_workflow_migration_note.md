# Workflow Migration Note

Subject: Juice Shop CI workflow maintenance

This technical note describes the current organization of server tests.

Following a workflow consolidation, the dedicated server-test job was removed.

Server-side tests are now executed by the unit-tests job.

The unit-tests job uses the command npm test.

The command npm run test:server:coverage is no longer part of the current workflow.

The coverage-report job consumes the results produced by unit-tests.

Conclusion: server tests are handled by unit-tests rather than a dedicated server-test job.
