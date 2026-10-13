"""Repeatable local capture/replay experiment. No network or real vehicle."""
import csv
import json
import secrets
import tempfile
from dataclasses import asdict
from pathlib import Path
from . import Gateway, Store, SimulatedECU, make_command

def run(output='evidence'):
    output=Path(output); output.mkdir(parents=True,exist_ok=True)
    key=secrets.token_bytes(32)
    captured=make_command('veh01',key,1000,command_id='captured01')
    results=[]; events=[]
    with tempfile.TemporaryDirectory() as temp:
        for secure in (False,True):
            mode='secured' if secure else 'vulnerable'
            ecu=SimulatedECU()
            def log(e): events.append(dict(e,mode=mode,test_id='capture_replay'))
            gateway=Gateway(Store(Path(temp)/(mode+'.sqlite')),
                            {('veh01','cloud','v1'):key},ecu,clock=lambda:1000,
                            secure=secure,event_sink=log)
            for label in ('original','replay'):
                result=gateway.handle_wire(json.dumps(captured).encode())
                results.append(dict(mode=mode,submission=label,accepted=result.accepted,
                                    reason=result.reason,execution_count=ecu.execution_count,
                                    door_state=ecu.states.get('veh01','locked')))
    with (output/'replay_results.csv').open('w',newline='') as f:
        w=csv.DictWriter(f,fieldnames=list(results[0])); w.writeheader(); w.writerows(results)
    (output/'security_events.jsonl').write_text(''.join(json.dumps(e)+'\n' for e in events))
    (output/'replay_results.json').write_text(json.dumps(results,indent=2)+'\n')
    print(json.dumps(results,indent=2))
    assert results[1]['execution_count']==2
    assert results[3]['execution_count']==1 and results[3]['reason']=='duplicate_command'
    return results

if __name__=='__main__': run()
