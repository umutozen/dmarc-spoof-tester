#!/usr/bin/env python3

import smtplib
import socket
import ssl
import argparse
from email.message import EmailMessage
from typing import List, Optional

__author__ = "Umut ÖZEN"
__version__ = "1.0.0"

class OutputFormatter:
    RESET = '\033[0m'
    BOLD = '\033[1m'
    GREEN = '\033[92m'
    RED = '\033[91m'
    YELLOW = '\033[93m'

    @classmethod
    def print_banner(cls):
        print(f"{cls.BOLD}\n"
              f"{'=' * 65}\n"
              f"  [{cls.RED}⚡{cls.RESET}{cls.BOLD}] DMARC & SPF Spoofing Security Tester\n"
              f"{'=' * 65}{cls.RESET}")

    @classmethod
    def log(cls, level: str, message: str, inline: bool = False):
        end_char = "" if inline else "\n"
        colors = {
            "info": cls.BOLD,
            "success": cls.GREEN,
            "warning": cls.YELLOW,
            "danger": cls.RED
        }
        color = colors.get(level, cls.RESET)
        print(f"{color}{message}{cls.RESET}", end=end_char, flush=inline)

class SpoofTester:
    def __init__(self, target_domain: str, mx_servers: List[str], recipient: str, sender: Optional[str] = None, is_subdomain: bool = False):
        self.target_domain = target_domain
        self.mx_servers = mx_servers
        self.recipient = recipient
        self.is_subdomain = is_subdomain
        self.sender = sender or f"admin@{'test.' if is_subdomain else ''}{target_domain}"
        self.ports = [587, 25, 465, 2525]

    def _build_payload(self) -> EmailMessage:
        msg = EmailMessage()
        domain_type = "subdomain" if self.is_subdomain else "domain"
        host = self.sender.split('@')[1]
        
        msg.set_content(f"Security validation test.\n"
                        f"Unauthorized source mimicking {domain_type} ({host}).\n"
                        f"DMARC/SPF enforcement verification.")
        
        msg['Subject'] = f'Security Audit: DMARC {domain_type.capitalize()} Validation'
        msg['From'] = f'"IT Administrator" <{self.sender}>'
        msg['To'] = self.recipient
        msg['Date'] = smtplib.email.utils.formatdate(localtime=True)
        return msg

    def _attempt_delivery(self, mx: str, port: int, payload: EmailMessage) -> bool:
        server = None
        try:
            if port == 465:
                context = ssl._create_unverified_context()
                server = smtplib.SMTP_SSL(mx, port, timeout=7, context=context)
            else:
                server = smtplib.SMTP(mx, port, timeout=7)
            
            OutputFormatter.log("success", " [CONNECTED]", inline=False)
            server.ehlo('mail.google.com')
            
            if port in [25, 587, 2525]:
                try:
                    server.starttls()
                    server.ehlo('mail.google.com')
                    OutputFormatter.log("success", "     [+] STARTTLS established.")
                except smtplib.SMTPError:
                    OutputFormatter.log("warning", "     [-] STARTTLS fallback.")
                except Exception:
                    pass

            OutputFormatter.log("info", "     [+] Dispatching payload...")
            server.send_message(payload)
            
            print(f"\n{OutputFormatter.RED}{OutputFormatter.BOLD}  [!!!] VULNERABILITY DETECTED [!!!]{OutputFormatter.RESET}")
            print(f"{OutputFormatter.RED}  Spoofed payload accepted.{OutputFormatter.RESET}")
            print(f"{OutputFormatter.RED}  DMARC/SPF enforcement bypassed or missing.{OutputFormatter.RESET}")
            return True
            
        except smtplib.SMTPRecipientsRefused as e:
            OutputFormatter.log("success", f"\n     [✓] SECURE: Recipient refused -> {e}")
            return True
        except smtplib.SMTPSenderRefused as e:
            OutputFormatter.log("success", f"\n     [✓] SECURE: Sender rejected -> {e}")
            return True
        except smtplib.SMTPDataError as e:
            OutputFormatter.log("success", f"\n     [✓] SECURE: Payload dropped -> {e}")
            return True
        except (TimeoutError, ConnectionRefusedError, socket.timeout, OSError):
            OutputFormatter.log("warning", " [TIMEOUT/CLOSED]")
        except Exception as e:
            OutputFormatter.log("warning", f"\n     [-] Exception: {e}")
        finally:
            if server:
                try:
                    server.quit()
                except:
                    pass
        return False

    def execute(self):
        OutputFormatter.print_banner()
        print(f"{OutputFormatter.BOLD}[*] Domain:{OutputFormatter.RESET}    {self.target_domain}")
        print(f"{OutputFormatter.BOLD}[*] Sender:{OutputFormatter.RESET}    {self.sender}")
        print(f"{OutputFormatter.BOLD}[*] Recipient:{OutputFormatter.RESET} {self.recipient}")
        print(f"{OutputFormatter.BOLD}[*] MX Nodes:{OutputFormatter.RESET}  {', '.join(self.mx_servers)}")
        print("-" * 65)

        payload = self._build_payload()
        success = False

        for mx in self.mx_servers:
            if success:
                break
            OutputFormatter.log("warning", f"\n[*] Evaluating MX: {mx}")
            for port in self.ports:
                OutputFormatter.log("info", f"  -> Port {port} connect...", inline=True)
                if self._attempt_delivery(mx, port, payload):
                    success = True
                    break

        if not success:
            OutputFormatter.log("warning", "\n[!] SMTP transaction failed across all target ports/nodes.")

        print(f"\n{OutputFormatter.BOLD}{'=' * 65}{OutputFormatter.RESET}")
        OutputFormatter.log("success", "  Audit Complete.")
        print(f"{OutputFormatter.BOLD}{'=' * 65}{OutputFormatter.RESET}\n")

def main():
    parser = argparse.ArgumentParser(description="DMARC/SPF Spoofing Validation Utility")
    parser.add_argument("-d", "--domain", required=True, help="Target domain")
    parser.add_argument("-m", "--mx", required=True, nargs="+", help="Target MX nodes")
    parser.add_argument("-t", "--to", required=True, help="Recipient email")
    parser.add_argument("-s", "--sender", help="Spoofed sender email override")
    parser.add_argument("--subdomain", action="store_true", help="Apply subdomain rules validation")
    args = parser.parse_args()

    tester = SpoofTester(
        target_domain=args.domain,
        mx_servers=args.mx,
        recipient=args.to,
        sender=args.sender,
        is_subdomain=args.subdomain
    )
    tester.execute()

if __name__ == "__main__":
    main()
