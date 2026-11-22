"""Member 4 experiment: SMS sender spoofing, before and after. Local only."""
#python -m unittest tests.test_sms -v
#python -m tcu_gateway.demo_sms
import csv
import json
import secrets
import tempfile
from pathlib import Path
from . import Gateway, Store, SimulatedECU
from .sms import SMSAdapter, SMSEmulator, make_sms_text

OWNER = '+15550001111'   # fake numbers
NOW = 1000

def run(output='evidence'):
    output = Path(output); output.mkdir(parents=True, exist_ok=True)
    key = secrets.token_bytes(32)
    rows, events = [], []
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as temp:
        for secure in (False, True):
            mode = 'secured' if secure else 'vulnerable'
            ecu = SimulatedECU()
            def log(e, mode=mode): events.append(dict(e, mode=mode, test_id='sms_spoofing'))
            gw = Gateway(Store(Path(temp) / (mode + '.sqlite')), {('veh01', 'sms', 'v1'): key},
                         ecu, clock=lambda: NOW, secure=secure, event_sink=log)
            sms = SMSEmulator(SMSAdapter(gw, trusted_numbers={OWNER}, event_sink=log))
            def step(name, sender, text):
                r = sms.send(sender, text)
                rows.append(dict(mode=mode, step=name, accepted=r.accepted, reason=r.reason,
                                 execution_count=ecu.execution_count,
                                 door_state=ecu.states.get('veh01', 'locked')))
            # Attack: attacker spoofs the owner's number. Same input in both modes.
            step('forged_unlock', OWNER, 'UNLOCK veh01')
            step('forged_unlock_again', OWNER, 'UNLOCK veh01')
            if secure:  # normal use still works, and a captured SMS cannot be replayed
                good = make_sms_text('veh01', key, NOW, command_id='sms-demo-1')
                step('legit_signed_unlock', OWNER, good)
                step('replay_of_legit', '+15559998888', good)
    with (output / 'sms_results.csv').open('w', newline='') as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0])); w.writeheader(); w.writerows(rows)
    (output / 'sms_results.json').write_text(json.dumps(rows, indent=2) + '\n')
    (output / 'sms_events.jsonl').write_text(''.join(json.dumps(e) + '\n' for e in events))
    print(json.dumps(rows, indent=2))
    v = {r['step']: r for r in rows if r['mode'] == 'vulnerable'}
    s = {r['step']: r for r in rows if r['mode'] == 'secured'}
    assert v['forged_unlock']['accepted'] and v['forged_unlock']['door_state'] == 'unlocked'
    assert v['forged_unlock_again']['execution_count'] == 2
    assert not s['forged_unlock']['accepted'] and s['forged_unlock_again']['door_state'] == 'locked'
    assert s['forged_unlock_again']['execution_count'] == 0
    assert s['legit_signed_unlock']['accepted'] and s['replay_of_legit']['execution_count'] == 1
    return rows

if __name__ == '__main__':
    run()