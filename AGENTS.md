# Agent Instructions

## Project purpose
Develop a defensive security monitoring tool that analyzes
authentication events and assesses potential security risks.

## Coding standards
- Use readable Python and descriptive function names.
- Handle errors with clear messages and exit codes.
- Prefer the Python standard library when possible.
- Keep security analysis and risk classification modular.

## Security guardrails
- Only analyze authorized systems and log data.
- Never disable security protections.
- Never collect passwords or authentication secrets.
- Keep real security logs and personal information out of Git.
- Use synthetic data for public tests.
- Do not automatically block users or network traffic.

## Development workflow
- Link changes to a GitHub issue.
- Develop features on separate branches.
- Document AI-assisted changes.
- Test changes before creating a pull request.
- Require human verification before merging.

## Testing
- Verify valid and invalid input.
- Verify exit codes and error handling.
- Test risk classification against defined criteria.
- Document actual results without inventing evidence.