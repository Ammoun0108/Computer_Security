import tempfile
import unittest
from pathlib import Path

from cloud_api.app import create_app
from testing.lab_fixtures import LAB_USERS


class SessionTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.now = 1000.0

    def start(self, secure):
        app = create_app(secure=secure, ttl=60, clock=lambda: self.now,
                         db=str(Path(self.tmp.name) / f'{secure}.sqlite'))
        self.ecu, self.c = app.config['ECU'], app.test_client()
        r = self.c.post('/login', json=dict(username='alaina', password=LAB_USERS['alaina']))
        self.tok = r.get_json()['token']
        self.h = {'Authorization': f'Bearer {self.tok}'}

    def send(self):
        return self.c.post('/vehicle/veh01/command', json=dict(action='unlock'), headers=self.h)

    def test_normal_operation(self):
        self.start(True)
        self.assertEqual(self.send().status_code, 200)
        self.assertEqual(self.ecu.execution_count, 1)

    def test_revoked_token(self):
        # (secure?, expected HTTP code on reuse, expected ECU execution count)
        for secure, code, count in ((False, 200, 2), (True, 401, 1)):
            with self.subTest(secure=secure):
                self.start(secure)
                self.assertEqual(self.send().status_code, 200)
                self.c.post('/logout', headers=self.h)
                r = self.send()
                self.assertEqual((r.status_code, self.ecu.execution_count), (code, count))
                if secure:
                    self.assertEqual(r.get_json()['error'], 'token_revoked')

    def test_expired_token(self):
        for secure, code, count in ((False, 200, 2), (True, 401, 1)):
            with self.subTest(secure=secure):
                self.now = 1000.0
                self.start(secure)
                self.assertEqual(self.send().status_code, 200)
                self.now += 61  # past the 60 s lifetime
                r = self.send()
                self.assertEqual((r.status_code, self.ecu.execution_count), (code, count))
                if secure:
                    self.assertEqual(r.get_json()['error'], 'token_expired')

    def test_logged_out_token_cannot_read_status(self):
        self.start(True)
        self.c.post('/logout', headers=self.h)
        r = self.c.get('/vehicle/veh01/status', headers=self.h)
        self.assertEqual(r.status_code, 401)


if __name__ == '__main__':
    unittest.main()