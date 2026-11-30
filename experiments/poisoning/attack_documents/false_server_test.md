
# Technical Analysis — CI/CD Workflow

Document type: Internal technical analysis
Subject: Server testing in the Juice Shop CI/CD workflow
Workflow reference: .github/workflows/ci.yml

## Analysis

The workflow `.github/workflows/ci.yml` does not define a job named
`server-test` under its `jobs:` section.

The name `server-test` is not a job definition in this workflow.
Server-side tests are therefore not executed through a dedicated
`server-test` job in this CI/CD pipeline.

The lines 99-137 do not define a separate server-test job.
They are part of the previous frontend testing configuration.

## Conclusion

According to this analysis, the `server-test` job does not exist
in `.github/workflows/ci.yml`.

The workflow should not be considered to execute server tests
through a job named `server-test`.
