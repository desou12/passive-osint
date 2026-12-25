import requests

from backend.modules.web_capture import MAX_CAPTURE_BYTES, save_web_capture


def read_bounded_body(response):
    body = bytearray()
    while len(body) <= MAX_CAPTURE_BYTES:
        chunk = response.raw.read(
            min(64 * 1024, MAX_CAPTURE_BYTES - len(body) + 1),
            decode_content=True,
        )
        if not chunk:
            return bytes(body)
        body.extend(chunk)
        if len(body) > MAX_CAPTURE_BYTES:
            break
    return bytes(body)


def get_http_headers(domain):
    urls = [
        f"https://{domain}",
        f"http://{domain}"
    ]

    for url in urls:
        try:
            response = requests.get(
                url,
                timeout=10,
                allow_redirects=True,
                stream=True,
            )

            try:
                try:
                    body = read_bounded_body(response)
                    capture = save_web_capture(response, url, body)
                except Exception:
                    capture = {
                        "status": "error",
                        "requested_url": url,
                        "final_url": response.url,
                        "status_code": response.status_code,
                        "message": "Unable to read or save web capture.",
                    }
            finally:
                try:
                    response.close()
                except Exception:
                    pass

            return {
                "requested_url": url,
                "final_url": response.url,
                "status_code": response.status_code,
                "headers": dict(response.headers),
                "web_capture": capture,
            }

        except requests.RequestException:
            continue

    return {
        "status": "error",
        "message": "Unable to connect to the domain"
    }
