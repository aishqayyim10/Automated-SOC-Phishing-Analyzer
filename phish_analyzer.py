import argparse
import sys
import os
import email
from email import policy
import re
import hashlib
import requests

# --- CONFIGURATION ---
# VirusTotal API Key
VT_API_KEY = "your_actual_api_key_here"
# ---------------------

class PhishAnalyzer:
    """Core engine for analyzing suspicious .eml files."""
    
    def __init__(self, file_path):
        self.file_path = file_path
        self.parsed_email = None
        self.metadata = {}
        self.urls = set()
        self.attachments = []

    def parse_headers(self):
        """Reads the .eml file and extracts the routing headers."""
        try:
            with open(self.file_path, 'rb') as f:
                self.parsed_email = email.message_from_binary_file(f, policy=policy.default)
            
            self.metadata['Subject'] = self.parsed_email.get('Subject', 'No Subject')
            self.metadata['From'] = self.parsed_email.get('From', 'Unknown Sender')
            self.metadata['To'] = self.parsed_email.get('To', 'Unknown Recipient')
            self.metadata['Date'] = self.parsed_email.get('Date', 'Unknown Date')
            self.metadata['Return-Path'] = self.parsed_email.get('Return-Path', 'Not Found')
            return True
        except Exception as e:
            print(f"[!] Fatal Error parsing email: {e}")
            return False

    def extract_urls(self):
        """Scans the email body for URLs."""
        if not self.parsed_email:
            return
        body_content = ""
        
        if self.parsed_email.is_multipart():
            for part in self.parsed_email.walk():
                content_type = part.get_content_type()
                if content_type in ['text/plain', 'text/html']:
                    try:
                        body_content += part.get_content()
                    except:
                        continue
        else:
            try:
                body_content = self.parsed_email.get_content()
            except:
                pass
        
        url_pattern = re.compile(r'https?://[^\s<>"\']+')
        found_urls = url_pattern.findall(body_content)
        for url in found_urls:
            self.urls.add(url)

    def extract_attachments(self):
        """Identifies attachments and calculates their SHA-256 hash in memory."""
        if not self.parsed_email:
            return
            
        if self.parsed_email.is_multipart():
            for part in self.parsed_email.walk():
                if part.get_content_disposition() == 'attachment':
                    filename = part.get_filename() or "Unknown_Filename"
                    file_payload = part.get_payload(decode=True)
                    if file_payload:
                        file_hash = hashlib.sha256(file_payload).hexdigest()
                        self.attachments.append({
                            'filename': filename,
                            'sha256': file_hash
                        })

    def check_virustotal(self, file_hash):
        """Queries the VirusTotal API to see if the hash is known malware."""
        if VT_API_KEY == "PASTE_YOUR_API_KEY_HERE" or not VT_API_KEY:
            return "VT API Key Not Set"

        url = f"https://www.virustotal.com/api/v3/files/{file_hash}"
        headers = {
            "accept": "application/json",
            "x-apikey": VT_API_KEY
        }

        try:
            response = requests.get(url, headers=headers)
            
            if response.status_code == 200:
                data = response.json()
                stats = data['data']['attributes']['last_analysis_stats']
                malicious_count = stats['malicious']
                total_engines = malicious_count + stats['undetected']
                
                if malicious_count > 0:
                    return f"DANGEROUS ({malicious_count}/{total_engines} vendors flagged this)"
                else:
                    return "CLEAN (0 vendors flagged this)"
            elif response.status_code == 404:
                return "UNKNOWN (Hash not found in VirusTotal database)"
            else:
                return f"API Error: {response.status_code}"
                
        except Exception as e:
            return "Connection Failed"

    def run(self):
        """Main execution flow."""
        print("-" * 65)
        print(f"[*] Analyzing: {os.path.basename(self.file_path)}")
        print("-" * 65)
        
        if self.parse_headers():
            print("[+] Headers extracted successfully:\n")
            print(f"    Subject:     {self.metadata['Subject']}")
            print(f"    From:        {self.metadata['From']}")
            print(f"    Return-Path: {self.metadata['Return-Path']}")
            print(f"    To:          {self.metadata['To']}")
            print(f"    Date:        {self.metadata['Date']}")
            
            self.extract_urls()
            print("\n[!] Extracted URLs:")
            if self.urls:
                for url in self.urls:
                    print(f"    - {url}")
            else:
                print("    - No URLs found.")
            
            self.extract_attachments()
            print("\n[!] Attachments Found:")
            if self.attachments:
                for att in self.attachments:
                    print(f"    - File: {att['filename']}")
                    print(f"      SHA256: {att['sha256']}")
                    print("      [*] Querying VirusTotal...")

                    vt_verdict = self.check_virustotal(att['sha256'])
                    
                    # Note: Wannacry hash for testing 
                    # vt_verdict = self.check_virustotal("24d004a104d4d54034dbcffc2a4b19a11f39008a575aa614ea04703480b1022c") 
                    
                    print(f"      [=>] Verdict: {vt_verdict}")
            else:
                print("    - No attachments detected.")
                
        print("-" * 65)

def main():
    parser = argparse.ArgumentParser(description="Automated Phishing Email Analyzer (SOC CLI Tool)")
    parser.add_argument("-f", "--file", required=True, help="Path to the suspicious .eml file")
    args = parser.parse_args()

    if not os.path.exists(args.file):
        print(f"[!] Error: The file '{args.file}' was not found.")
        sys.exit(1)

    analyzer = PhishAnalyzer(args.file)
    analyzer.run()

if __name__ == "__main__":
    main()