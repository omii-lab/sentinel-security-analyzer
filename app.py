
from flask import Flask, render_template, request
from markupsafe import escape
import socket
import ipaddress
from urllib.parse import urlsplit
from urllib3 import HTTPConnectionPool, HTTPSConnectionPool
from urllib3.util import Timeout
from urllib3.exceptions import HTTPError

app = Flask(__name__)


# Validate URL and obtain safe public IP addresses
def validate_url(website):
    try:
        parsed = urlsplit(website)

        if parsed.scheme not in ("http", "https"):
            raise ValueError("Only HTTP and HTTPS URLs are allowed")

        if not parsed.hostname:
            raise ValueError("Invalid website URL")

        if parsed.username or parsed.password:
            raise ValueError("Login credentials in URLs are not allowed")

        hostname = parsed.hostname.lower()

        if hostname == "localhost" or hostname.endswith(".localhost"):
            raise ValueError("Localhost URLs are not allowed")

        expected_port = 443 if parsed.scheme == "https" else 80

        if parsed.port not in (None, expected_port):
            raise ValueError("Only standard web ports are allowed")

        addresses = socket.getaddrinfo(
            hostname,
            expected_port,
            type=socket.SOCK_STREAM
        )

        ip_addresses = {
            ipaddress.ip_address(address[4][0])
            for address in addresses
        }

        if not ip_addresses:
            raise ValueError("Could not resolve website address")

        for ip in ip_addresses:
            if not ip.is_global:
                raise ValueError(
                    "Private or unsafe IP addresses are not allowed"
                )

        return sorted(
            ip_addresses,
            key=lambda ip: (ip.version, int(ip))
        )

    except ValueError:
        raise

    except OSError:
        raise ValueError("Could not resolve website address")


# Connect directly to a validated IP address
def connect_to_validated_ip(website, ip_address):
    parsed = urlsplit(website)

    hostname = parsed.hostname
    port = parsed.port or (
        443 if parsed.scheme == "https" else 80
    )

    host_header = f"[{hostname}]" if ":" in hostname else hostname

    path = parsed.path or "/"

    if parsed.query:
        path += "?" + parsed.query

    if parsed.scheme == "https":
        pool = HTTPSConnectionPool(
            ip_address,
            port=port,
            server_hostname=hostname,
            assert_hostname=hostname,
            cert_reqs="CERT_REQUIRED",
            timeout=Timeout(connect=5, read=5)
        )

    else:
        pool = HTTPConnectionPool(
            ip_address,
            port=port,
            timeout=Timeout(connect=5, read=5)
        )

    try:
        response = pool.request(
            "GET",
            path,
            headers={"Host": host_header},
            redirect=False,
            retries=False,
            assert_same_host=False,
            preload_content=False
        )

        status = response.status
        headers = response.headers

        response.close()

        return status, headers

    finally:
        pool.close()


# Check website security headers
def check_security_headers(response_headers):
    headers_to_check = {
        "Strict-Transport-Security": "HSTS",
        "Content-Security-Policy": "CSP",
        "X-Content-Type-Options": "X-Content-Type-Options",
        "X-Frame-Options": "X-Frame-Options"
    }

    results = []

    for header, name in headers_to_check.items():
        if header in response_headers:
            results.append(f"✅ {name} is present")
        else:
            results.append(f"⚠️ {name} is missing")

    return results


@app.route("/")
def home():
    return render_template("index.html")


@app.route("/scan", methods=["POST"])
def scan():
    website = request.form.get("url", "").strip()

    if not website.startswith(("http://", "https://")):
        website = "https://" + website

    try:
        # Validate URL and obtain safe IP addresses
        validated_ips = validate_url(website)

        # Connect directly to a validated IP
        status_code, response_headers = connect_to_validated_ip(
            website,
            str(validated_ips[0])
        )

        parsed = urlsplit(website)

        # HTTPS check
        if parsed.scheme == "https":
            https_result = "✅ HTTPS is enabled"
            ssl_result = "✅ SSL certificate is valid"
        else:
            https_result = "⚠️ HTTPS is not being used"
            ssl_result = (
                "⚠️ SSL check skipped: Website is not using HTTPS"
            )

        # Security headers check
        header_results = check_security_headers(response_headers)
        
        # Security score
        score = 0

        # HTTPS score
        if parsed.scheme == "https":
            score += 20

        # SSL certificate score
        if parsed.scheme == "https" and ssl_result == "✅ SSL certificate is valid":
            score += 20

        # Security headers score
        score += sum(
            15 for result in header_results
            if result.startswith("✅")
        )

        return f"""
        
        <h2>🛡️ Sentinel Security Analyzer</h2>

        <p><b>Website:</b> {escape(website)}</p>

        <p><b>Status Code:</b> {status_code}</p>

        <p>{https_result}</p>

        <p>{ssl_result}</p>

        <h3>🛡️ Security Score: {score}/100</h3>

        <h3>🔐 Security Headers</h3>

        {"<br>".join(header_results)}
        """

    except ValueError as e:
        return f"""
        <h2>🛡️ Sentinel Security Analyzer</h2>
        <p>⚠️ URL rejected: {escape(str(e))}</p>
        """

    except HTTPError as e:
        return f"""
        <h2>🛡️ Sentinel Security Analyzer</h2>
        <p>❌ Could not connect to this website.</p>
        <p>Error: {escape(str(e))}</p>
        """


if __name__ == "__main__":
    app.run(debug=False)
