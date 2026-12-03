import urllib.parse

def transform_b4(url: str) -> str:
    if not url.startswith(('http://', 'https://')):
        url = 'http://' + url
    try:
        parsed = urllib.parse.urlparse(url)
        if not parsed.hostname:
            return url
            
        parts = parsed.hostname.split('.')
        new_parts = []
        if len(parts) >= 2:
            # Check for common ccTLD (e.g. co.uk)
            cctlds = {'co.uk', 'com.au', 'com.br', 'co.jp', 'co.in', 'co.za', 'com.mx', 'org.uk', 'net.uk'}
            if len(parts) >= 3 and f"{parts[-2]}.{parts[-1]}" in cctlds:
                new_parts = ["SUB"] * (len(parts) - 3) + ["DOMAIN", "TLD", "TLD"]
            else:
                new_parts = ["SUB"] * (len(parts) - 2) + ["DOMAIN", "TLD"]
        else:
            new_parts = ["DOMAIN"] * len(parts)
            
        new_hostname = ".".join(new_parts)
        
        new_netloc = new_hostname
        if parsed.port:
            new_netloc += f":{parsed.port}"
            
        new_parsed = parsed._replace(netloc=new_netloc)
        return urllib.parse.urlunparse(new_parsed)
    except Exception:
        return url
