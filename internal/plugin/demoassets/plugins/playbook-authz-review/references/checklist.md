# Authorization boundary checklist

- [ ] Identity matrix covers every role the engagement authorizes.
- [ ] Object reference comparisons happen across tenants, not only across roles in one tenant.
- [ ] Read, write, delete and export operations are all exercised at the same object.
- [ ] Tenant selectors in request bodies/headers are checked, not just URL path IDs.
- [ ] Replays stay inside the authorized scope and RoE time windows.
- [ ] Candidate findings link to evidence and are clearly separated from verified findings.
- [ ] No secrets from request/response headers reach the report.
