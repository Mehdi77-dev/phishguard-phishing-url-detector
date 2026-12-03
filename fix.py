content=open('phishguard-dashboard/src/App.jsx', encoding='utf-8').read()
content=content.replace('â†’', '→').replace('âœ“', '✓').replace('â–■', '■').replace('â– ', '■')
open('phishguard-dashboard/src/App.jsx', 'w', encoding='utf-8').write(content)
