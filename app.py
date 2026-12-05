
from flask import Flask, render_template, request
import requests
import ssl
import socket

app = Flask(__name__)


def check_ssl(website):
    try:
        hostname = website.replace(
            "https://", ""
        ).replace("http://", "").split("/")[0]

        context = ssl.create_default_context()

        with socket.create_connection(
            (hostname, 443), timeout=5
        ) as sock:
            with context.wrap_socket(
                sock, server_hostname=hostname
            ) as secure_sock:
                certificate = secure_sock.getpeercert()

        if certificate:
            return "✅ SSL certificate is valid"
        else:
            return "⚠️ SSL certificate information not available"

    except Exception as e:
        return f"❌ SSL check failed: {e}"


def check_security_headers(response):
    headers_to_check = {
        "Strict-Transport-Security": "HSTS",
        "Content-Security-Policy": "CSP",
        "X-Content-Type-Options": "X-Content-Type-Options",
        "X-Frame-Options": "X-Frame-Options"
    }

    results = []

    for header, name in headers_to_check.items():
        if header in response.headers:
            results.append(f"✅ {name} is present")
        else:
            results.append(f"⚠️ {name} is missing")

    return results


@app.route("/")
def home():
    return render_template("index.html")


@app.route("/scan", methods=["POST"])
def scan():
    website = request.form["url"].strip()

    if not website.startswith(("http://", "https://")):
        website = "https://" + website

    try:
        response = requests.get(
            website,
            timeout=5,
            allow_redirects=True
        )

        # HTTPS check
        if website.startswith("https://"):
            https_result = "✅ HTTPS is enabled"
        else:
            https_result = "⚠️ HTTPS is not being used"

        # SSL check
        ssl_result = check_ssl(website)

        # Security headers check
        header_results = check_security_headers(response)

        # Security score
        score = 0

        if website.startswith("https://"):
            score += 20

        if "SSL certificate is valid" in ssl_result:
            score += 20

        score += sum(
            15 for result in header_results
            if result.startswith("✅")
        )

        return f"""
        <h2>🛡️ Sentinel Security Analyzer</h2>

        <p><b>Website:</b> {website}</p>

        <p><b>Status Code:</b> {response.status_code}</p>

        <p>{https_result}</p>

        <p>{ssl_result}</p>

        <h3>🛡️ Security Score: {score}/100</h3>

        <h3>🔐 Security Headers</h3>

        {"<br>".join(header_results)}
        """

    except requests.exceptions.RequestException as e:
        return f"""
        <h2>🛡️ Sentinel Security Analyzer</h2>
        <p>❌ Could not connect to this website.</p>
        <p>Error: {e}</p>
        """


if __name__ == "__main__":
    app.run(debug=True)
