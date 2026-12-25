from wafw00f.main import WAFW00F


def detect_waf(domain):
    try:
        target = f"https://{domain}"

        w = WAFW00F(target)
        results = w.identwaf()

        if results:
            return {
                "detected": True,
                "waf": results
            }

        return {
            "detected": False,
            "waf": []
        }

    except Exception as e:
        return {
            "detected": False,
            "waf": [],
            "error": str(e)
        }