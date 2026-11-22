import argparse
from cloud_api.app import create_app

p = argparse.ArgumentParser()
p.add_argument('--mode', choices=['vulnerable', 'secured'], default='secured')
p.add_argument('--ttl', type=int, default=900, help='token lifetime in seconds')
a = p.parse_args()
print(f'Running in {a.mode.upper()} mode (token lifetime {a.ttl}s)')
create_app(secure=(a.mode == 'secured'), ttl=a.ttl).run(port=5001)