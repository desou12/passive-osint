
# Testing Documentation
## Passive OSINT Evidence Generator

### 1. Testing Overview
The application was tested to check domain validation, OSINT data collection, report generation and evidence integrity.

### 2. Test Cases

| Test ID | Test Description | Expected Result | Status |
|---|---|---|---|
| TC01 | Enter valid domain (example.com) | Domain accepted | PASS |
| TC02 | Enter invalid domain | Error message displayed | PASS |
| TC03 | DNS lookup | DNS records collected | PASS |
| TC04 | RDAP lookup | Registration information retrieved | PASS |
| TC05 | HTTP header collection | Headers displayed | PASS |
| TC06 | WAF detection | Detection result displayed | PASS |
| TC07 | Subdomain discovery | Subdomain results displayed | PASS |
| TC08 | PDF report generation | PDF report generated | PASS |
| TC09 | Evidence integrity verification | VERIFIED status displayed | PASS |

### 3. Testing Environment

- Operating System: Windows
- Programming Language: Python 3.11
- Frontend: React.js and Vite
- Backend: FastAPI
- Browser: Google Chrome
- Integrity Algorithm: SHA-256

### 4. Testing Results

The application successfully completed the tested operations. Valid domains were processed, invalid input was rejected, evidence reports were generated and the integrity verification feature returned a VERIFIED status.

### 5. Limitations

- Results may depend on internet connectivity.
- External services such as crt.sh may occasionally be unavailable.
- WAF detection results may vary depending on the target website.
- These tests do not guarantee that every external service or module will always succeed.

### 6. Conclusion

The testing process confirms that the main application features work under the tested conditions. Further testing with different domains and network conditions can improve reliability.
