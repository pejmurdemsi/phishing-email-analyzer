import sys
import re
from email import policy
from email.parser import BytesParser
from email.utils import parseaddr


class PhishingAnalyzer:
    def __init__(self, email_file):
        self.email_file = email_file

        self.suspicious_keywords = [
            "urgent", "verify", "suspended", "click here",
            "confirm", "password", "account", "bank",
            "update", "security", "alert",
            "doğrulama", "tıklayınız", "şifre", "hesap",
            "çalınma", "banka", "güvenlik", "güncelleme"
        ]

        self.shorteners = ["bit.ly", "tinyurl", "goo.gl"]
        self.suspicious_tlds = [".tk", ".ml", ".ga", ".cf", ".gq", ".xyz"]


    def parse_email(self):
        with open(self.email_file, "rb") as f:
            msg = BytesParser(policy=policy.default).parse(f)

        body = self.get_body(msg)

        return {
            "from": msg.get("From"),
            "to": msg.get("To"),
            "subject": msg.get("Subject"),
            "date": msg.get("Date"),
            "reply_to": msg.get("Reply-To"),
            "received": msg.get_all("Received", []),
            "body": body,
            "urls": self.extract_urls(body)
        }


    def get_body(self, msg):
        bodies = []

        if msg.is_multipart():
            for part in msg.walk():
                if part.get_content_type() in ("text/plain", "text/html"):
                    try:
                        bodies.append(part.get_content())
                    except:
                        continue
        else:
            try:
                bodies.append(msg.get_content())
            except:
                pass

        return "\n".join(bodies)


    def extract_urls(self, text):
        if not text:
            return []
        return re.findall(r"https?://[^\s\"'>]+", text)


    def check_keywords(self, text):
        found = []
        text = (text or "").lower()

        for kw in self.suspicious_keywords:
            if kw in text:
                found.append(kw)

        return found



    def check_suspicious_url(self, url):
        url_l = url.lower()

        if any(s in url_l for s in self.shorteners):
            return True

        if re.search(r"\d{1,3}(\.\d{1,3}){3}", url):
            return True

        if "@" in url:
            return True

        if any(url_l.endswith(tld) for tld in self.suspicious_tlds):
            return True

        return False


    def check_header_anomalies(self, data):
        issues = []

        from_addr = parseaddr(data["from"] or "")[1].lower()
        reply_to = parseaddr(data["reply_to"] or "")[1].lower()
        subject = (data["subject"] or "").lower()

        if from_addr and reply_to and from_addr != reply_to:
            issues.append("From and Reply-To mismatch")

        personal_domains = ["gmail.com", "yahoo.com", "hotmail.com", "outlook.com"]
        corporate_keywords = ["bank", "paypal", "amazon", "invoice", "payment"]

        if any(d in from_addr for d in personal_domains):
            if any(k in subject for k in corporate_keywords):
                issues.append("Personal email claiming corporate identity")

        return issues


    def analyze(self):
        print(f"\n[+] Analyzing: {self.email_file}")
        print("=" * 60)

        data = self.parse_email()
        risk_score = 0
        indicators = []

        print(f"FROM      : {data['from']}")
        print(f"TO        : {data['to']}")
        print(f"SUBJECT   : {data['subject']}")
        print(f"DATE      : {data['date']}")
        print(f"REPLY-TO  : {data['reply_to']}")


        text = (data["subject"] or "") + " " + (data["body"] or "")
        keywords = self.check_keywords(text)
        if keywords:
            risk_score += len(keywords)
            for k in keywords:
                indicators.append(f"Suspicious keyword: {k}")

        for url in data["urls"]:
            if self.check_suspicious_url(url):
                risk_score += 2
                indicators.append(f"Suspicious URL: {url}")

        header_issues = self.check_header_anomalies(data)
        for issue in header_issues:
            risk_score += 2
            indicators.append(issue)


        if risk_score >= 7:
            verdict = "LIKELY PHISHING"
        elif risk_score >= 4:
            verdict = "SUSPICIOUS"
        else:
            verdict = "LIKELY LEGITIMATE"

        print("\nIndicators:")
        if indicators:
            for i in indicators:
                print(f" - {i}")
        else:
            print(" - None")

        print("\n" + "-" * 60)
        print(f"Risk Score : {risk_score} / 10")
        print(f"Verdict    : {verdict}")
        print("=" * 60)



if __name__ == "__main__":
    if len(sys.argv) != 2:
        print("Usage: python phishing_analyzer.py <email.eml>")
        sys.exit(1)

    analyzer = PhishingAnalyzer(sys.argv[1])
    analyzer.analyze()
