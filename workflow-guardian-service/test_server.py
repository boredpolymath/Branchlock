import unittest
from unittest.mock import patch

import server
from server import parse_repository, scan_workflow, ScanError


class ScannerTest(unittest.TestCase):
    def test_accepts_owner_repository_and_github_url(self):
        self.assertEqual(parse_repository("octo-labs/payment-service"), ("octo-labs", "payment-service"))
        self.assertEqual(parse_repository("https://github.com/octo-labs/payment-service"), ("octo-labs", "payment-service"))

    def test_rejects_non_github_input(self):
        with self.assertRaises(ScanError):
            parse_repository("https://example.com/a/b")

    def test_detects_and_redacts_workflow_risks(self):
        findings = scan_workflow("ci.yml", "permissions: write-all\nuses: acme/action@v1\nrun: echo ${{ github.event.pull_request.title }}\nTOKEN: keep-me-hidden")
        self.assertEqual([finding["id"] for finding in findings], ["WG-004", "WG-021", "WG-012"])
        self.assertTrue(all("keep-me-hidden" not in finding["evidence"] for finding in findings))


    def test_reclaims_expired_rate_limit_clients(self):
        with patch.object(server, '_rate_limit', server.OrderedDict()), \
                patch.object(server, 'MAX_RATE_LIMIT_CLIENTS', 1), \
                patch.object(server.time, 'monotonic') as now:
            now.return_value = 1
            self.assertTrue(server.allow_scan('first'))
            self.assertFalse(server.allow_scan('second'))
            now.return_value += server.RATE_LIMIT_WINDOW_SECONDS
            self.assertTrue(server.allow_scan('second'))

    def test_applies_optional_server_connection_limit_and_timeout(self):
        with server.Server(('127.0.0.1', 0), server.Handler) as listener:
            self.assertEqual(listener.request_queue_size, 32)
            acquired = [listener.connections.acquire(blocking=False) for _ in range(server.MAX_CONNECTIONS)]
            self.assertTrue(all(acquired))
            self.assertFalse(listener.connections.acquire(blocking=False))


if __name__ == "__main__":
    unittest.main()
