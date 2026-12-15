import re, sys
p = sys.argv[1]
t = open(p, encoding='utf-8').read().split('\n')
inc = False
issues = []
for i, l in enumerate(t, 1):
    if l.startswith('```'):
        inc = not inc
        continue
    if inc or l.startswith('#'):
        continue
    if '<!-- CONTINUE' in l:
        issues.append((i, 'marker'))
    if l.startswith('|'):
        for cell in re.findall(r'`[^`]*`', l):
            if re.search(r'(?<!\\)\|', cell):
                issues.append((i, 'pipe-in-code:' + cell[:40]))
        cells = [c.strip() for c in re.split(r'(?<!\\)\|', l)[1:-1]]
        for c in cells:
            if c == '':
                issues.append((i, 'empty cell'))
            elif re.match(r'^[A-Za-z`$]', c) and re.search(r'[؀-ۿ]', c):
                issues.append((i, 'cell needs RLM:' + c[:30]))
        continue
    s = l.lstrip()
    s2 = re.sub(r'^(- |\d+\. |> )', '', s)
    if re.match(r'^[A-Za-z`$\[]', s2) and re.search(r'[؀-ۿ]', s2):
        issues.append((i, 'line needs RLM:' + s2[:40]))
    if '  ' in l.strip():
        issues.append((i, 'double space'))
    if re.search(r' [\.،؛)](\s|$)', l):
        issues.append((i, 'space before punct:' + l[:50]))
    m = re.search(r'(^|\s)(می|نمی) [؀-ۿ]+', l)
    if m:
        issues.append((i, 'ZWNJ mi:' + m.group(0)))
print(len(t), 'lines')
for x in issues[:120]:
    print(x)
print('total', len(issues))
