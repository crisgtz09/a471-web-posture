import unittest
from posture import assess, authorized_head
from unittest.mock import patch
class Tests(unittest.TestCase):
    def test_case_insensitive(self):
        records={r["control"]:r for r in assess({"X-Content-Type-Options":"nosniff","Content-Security-Policy":"frame-ancestors 'none'"})}
        self.assertEqual(records["Content type sniffing"]["status"],"present")
        self.assertEqual(records["Framing restriction"]["status"],"present")
        self.assertEqual(records["HSTS"]["status"],"review")
    def test_http_no_hsts(self):
        self.assertNotIn("HSTS",[r["control"] for r in assess({},"http")])
    def test_wrong_nosniff(self):
        self.assertEqual(next(r for r in assess({"x-content-type-options":"foo"}) if r["control"]=="Content type sniffing")["status"],"review")
    def test_reject_invalid(self):
        for url in ["http://example.test","https://user:pass@example.test","https://example.test/?token=1"]:
            with self.assertRaises(ValueError): authorized_head(url)
    @patch("posture.http.client.HTTPSConnection")
    def test_one_request_and_no_secrets(self, mock_conn):
        c=mock_conn.return_value
        c.getresponse.return_value.status=302
        c.getresponse.return_value.getheaders.return_value=[("Location","https://other.test"),("Set-Cookie","secret"),("X-Frame-Options","DENY")]
        result=authorized_head("https://example.test/")
        c.request.assert_called_once()
        self.assertEqual(result["status"],302)
        self.assertNotIn("secret",str(result))
if __name__=="__main__": unittest.main()
