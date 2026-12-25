import dns.resolver


def get_dns_records(domain):
    records = {}
    errors = []

    for record_type in ["A", "NS", "MX", "TXT"]:
        try:
            answers = dns.resolver.resolve(domain, record_type)

            records[record_type] = []

            for answer in answers:
                records[record_type].append(str(answer))

        except dns.resolver.NoAnswer:
            records[record_type] = []
        except Exception as error:
            records[record_type] = []
            errors.append(f"{record_type}: {error}")

    if errors:
        records["_errors"] = errors

    return records
