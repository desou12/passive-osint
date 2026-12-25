
import requests
import time


def get_subdomains(domain):
    url = f"https://crt.sh/?q=%.{domain}&output=json"

    subdomains = set()
    last_error = None

    for attempt in range(2):
        try:
            response = requests.get(
                url,
                timeout=(5, 10),
                headers={"User-Agent": "PassiveOSINT-EvidenceGenerator/1.0"}
            )

            response.raise_for_status()
            data = response.json()

            for entry in data:
                names = entry.get("name_value", "")

                for name in names.splitlines():
                    name = name.strip().lower()

                    if (
                        name.endswith(f".{domain}")
                        and "*" not in name
                    ):
                        subdomains.add(name)

            return {
                "status": "success",
                "count": len(subdomains),
                "subdomains": sorted(subdomains)
            }

        except requests.RequestException as e:
            last_error = str(e)

        except ValueError:
            return {
                "status": "error",
                "message": "Invalid response received from crt.sh",
                "subdomains": [],
                "count": 0
            }

        if attempt == 0:
            time.sleep(2)

    return {
        "status": "error",
        "message": f"crt.sh unavailable: {last_error}",
        "subdomains": [],
        "count": 0
    }
