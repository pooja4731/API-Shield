import re

for fname in ['UI_HTML/api_shield_login_themed.html', 'UI_HTML/api_shield_overview_themed.html', 'UI_HTML/api_shield_events_themed.html']:
    with open(fname, encoding='utf-8') as f:
        content = f.read()
    styles = re.findall(r'<style[^>]*>(.*?)</style>', content, re.DOTALL)
    body_match = re.search(r'<body[^>]*>(.*?)</body>', content, re.DOTALL)
    print(f'\n=== {fname} ===')
    if styles:
        print('--- LAST STYLE BLOCK (last 3000 chars) ---')
        print(styles[-1][-3000:])
    if body_match:
        print('--- BODY (first 5000 chars) ---')
        print(body_match.group(1)[:5000])
