import unittest

from detector import detect, parse_line


def line(second, status="Failed", ip="192.0.2.10", user="root"):
    minutes, seconds = divmod(second, 60)
    return (f"Dec 31 21:{minutes:02}:{seconds:02} lab sshd[1]: "
            f"{status} password for {user} from {ip} port 5000 ssh2")


def run(lines):
    return detect([parse_line(text, 2026) for text in lines])


class DetectorTests(unittest.TestCase):
    def test_parses_invalid_user(self):
        event = parse_line(line(1, user="invalid user admin"), 2026)
        self.assertEqual(event["user"], "admin")

    def test_parses_iso_timestamp(self):
        text = ("2026-12-31T21:00:01.5+03:00 lab sshd-session[9]: "
                "Accepted publickey for sara from 198.51.100.7 port 1 ssh2: ED25519 SHA256:x")
        self.assertEqual(parse_line(text, 2026)["status"], "Accepted")

    def test_ignores_other_lines(self):
        self.assertIsNone(parse_line("Dec 31 21:00:00 lab CRON[1]: session opened", 2026))

    def test_username_cannot_fake_the_ip(self):
        event = parse_line(line(1, user="invalid user x from 1.1.1.1 port 1 ssh2"), 2026)
        self.assertEqual(event["ip"], "192.0.2.10")

    def test_five_failures_raise_one_alert(self):
        alerts = run([line(s) for s in range(8)])
        self.assertEqual([a["severity"] for a in alerts], ["HIGH"])

    def test_four_failures_are_quiet(self):
        self.assertEqual(run([line(s) for s in range(4)]), [])

    def test_slow_failures_are_quiet(self):
        self.assertEqual(run([line(s * 60) for s in range(6)]), [])

    def test_success_after_failures_is_critical(self):
        alerts = run([line(s) for s in range(5)] + [line(10, "Accepted")])
        self.assertEqual(alerts[-1]["severity"], "CRITICAL")

    def test_success_from_another_ip_is_not_critical(self):
        alerts = run([line(s) for s in range(5)] + [line(10, "Accepted", "198.51.100.7")])
        self.assertEqual(len(alerts), 1)


if __name__ == "__main__":
    unittest.main()
