import ipaddress
from email.utils import parseaddr

# A few common two-part endings like ".co.uk". Without this, "bbc.co.uk"
# would wrongly be treated as the domain "co.uk".
TWO_PART_SUFFIXES = {
    "co.uk", "org.uk", "ac.uk", "gov.uk",
    "com.au", "net.au", "org.au",
    "co.in", "net.in", "org.in", "ac.in", "gov.in",
    "co.jp", "co.nz", "co.za", "com.br",
}


def get_domain_from_address(address):
    """'"Bank" <help@example.com>'  ->  'example.com'"""
    _, email_address = parseaddr(address or "")
    if "@" not in email_address:
        return ""
    return email_address.rsplit("@", 1)[1].strip().lower().rstrip(".")


def get_display_name(address):
    """'"Secure Bank" <help@example.com>'  ->  'Secure Bank'"""
    name, _ = parseaddr(address or "")
    return name.strip()


def get_base_domain(hostname):
    """'mail.login.example.com' -> 'example.com'  (simplified)"""
    if not hostname:
        return ""
    hostname = hostname.lower().rstrip(".")

    # IP addresses have no "base domain", so return them unchanged
    try:
        ipaddress.ip_address(hostname)
        return hostname
    except ValueError:
        pass

    labels = hostname.split(".")
    if len(labels) <= 2:
        return hostname
    last_two = ".".join(labels[-2:])
    if last_two in TWO_PART_SUFFIXES:
        return ".".join(labels[-3:])
    return last_two