import urllib.parse
import ipaddress
import socket

def is_internal_ip(ip_str: str) -> bool:
    try:
        ip = ipaddress.ip_address(ip_str)
        if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_unspecified:
            return True
        # Cloud metadata
        if ip.version == 4 and ip_str.startswith("169.254."):
            return True
        return False
    except ValueError:
        return False

def is_safe_url_for_runtime(url: str) -> bool:
    """
    Validates URL to prevent SSRF and invalid formats.
    Checks explicitly against:
    - localhost, 127.0.0.1, 0.0.0.0, ::1
    - RFC1918 (10.x, 172.16.x, 192.168.x)
    - link-local and cloud metadata addresses
    """
    if len(url) > 2048:
        return False
        
    try:
        parsed = urllib.parse.urlparse(url)
        scheme = parsed.scheme.lower()
        
        if scheme and scheme not in ['http', 'https']:
            return False
            
        netloc = parsed.hostname
        if not netloc:
            # Maybe it's lacking scheme
            if not url.startswith(('http://', 'https://')):
                parsed = urllib.parse.urlparse('http://' + url)
                netloc = parsed.hostname
                if not netloc:
                    return False
            else:
                return False
                
        netloc = netloc.lower()
        
        # Explicit blocking
        if netloc in ["localhost", "127.0.0.1", "0.0.0.0", "::1"]:
            return False
            
        # Check if IP
        try:
            # If it's an IP, verify it is public
            if is_internal_ip(netloc):
                return False
        except:
            pass # Not an IP
            
        # Basic domain format sanity
        if '.' not in netloc and netloc != "localhost":
            return False
            
        return True
    except Exception:
        return False
