# Computer Security
Connected Vehicle Cybersecurity Group Project


Member 1 (Alaina) Part:
Driver App and Sessions
Connected Vehicle Cybersecurity Project, Member 1 (driver application and sessions)

After running commands in terminal click refresh button
Add this line for auto refresh, put this line just before </script> in cloud_api/static/index.html:
setInterval(() => { if (token) refresh(); }, 2000);

Tested
- Vulnerable and secured runs of the revoked-token test
- Vulnerable and secured runs of the expired-token test using --ttl 10. The plan lists expired and revoked tokens separately, so do not skip this one.
- Screenshot of python3 -m unittest tests.test_sessions -v with all tests passing.
- Screenshot of a normal login, unlock and status in secured mode, to show legitimate use still works.
Code and merge
[ ] Commit and push your branch, then open a pull request.
[ ] Add a short README section or file covering setup (pip install flask), how to run each mode, and how to run the tests.
[ ] Message Member 2 about what you built, and tell the group that cloud_api/ is ready to merge.

Report
• Attack: a token that is expired or logged out is reused to send a command.
• Defense: the server checks expiry and logout revocation on every protected request. In secured mode the command is rejected with 401 and nothing is forwarded to the ECU (the execution count stays unchanged).
• Limitation: a stolen token still works until it expires or is revoked. This project does not detect token theft, and tokens live in server memory, so they are lost when the server restarts.

Next Steps
• Member 2 still has to finish ownership hardening, rate limiting and the API-abuse test.
• When Member 3's real tcu_gateway is merged, rerun your tests. If they still pass, delete cloud_api/gateway_stub.py.
## Member 5: CAN Network Segmentation & Door Lock ECU

### Requirements & Setup
- Python 3.10+
- Install dependencies:
  ```bash
  pip install -r requirements.txt
  ```

### Running Tests
Run all unit and integration tests:
```bash
pytest tests/ -v
```

Run Member 5 scenario test suite:
```bash
python run_member5_suite.py
```
