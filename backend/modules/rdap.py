import requests


def get_rdap_data(domain):
    url = f"https://rdap.org/domain/{domain}"

    try:
        response = requests.get(
            url,
            headers={"Accept": "application/rdap+json"},
            timeout=10
        )

        if response.status_code != 200:
            return {
                "status": "error",
                "http_status": response.status_code
            }

        data = response.json()

        return {
            "status": "success",
            "handle": data.get("handle"),
            "ldh_name": data.get("ldhName"),
            "status_codes": data.get("status", []),
            "events": data.get("events", []),
            "nameservers": data.get("nameservers", [])
        }

    except requests.RequestException as e:
        return {
            "status": "error",
            "message": str(e)
        }