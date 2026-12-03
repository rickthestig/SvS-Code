import urllib.request, urllib.parse, http.cookiejar, ssl, html, re, sys, pathlib
from html.parser import HTMLParser
class Inputs(HTMLParser):
 def __init__(self):super().__init__();self.fields={}
 def handle_starttag(self,tag,attrs):
  d=dict(attrs)
  if tag=='input' and 'name' in d:self.fields[d['name']]=d.get('value','')
op=urllib.request.build_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()),urllib.request.HTTPSHandler(context=ssl._create_unverified_context()))
base='https://10.10.20.1/'
def get(path):return op.open(base+path,timeout=60).read().decode()
def token(page):
 p=Inputs();p.feed(page);return p.fields['__csrf_magic']
def post(path,data):return op.open(base+path,urllib.parse.urlencode(data).encode(),timeout=90).read()
page=get('');post('index.php',{'__csrf_magic':token(page),'usernamefld':'admin','passwordfld':'pfsense','login':'Sign In'})
mode=sys.argv[1]
if mode=='backup':
 page=get('diag_backup.php');data=post('diag_backup.php',{'__csrf_magic':token(page),'download':'Download configuration as XML','backuparea':'','donotbackuprrd':'yes'})
 assert data.lstrip().startswith(b'<?xml');pathlib.Path(sys.argv[2]).write_bytes(data);pathlib.Path(sys.argv[2]).chmod(0o600);print('Backup saved')
elif mode in ('php','shell'):
 page=get('diag_command.php');data={'__csrf_magic':token(page),'submit':'EXECPHP' if mode=='php' else 'EXEC','txtPHPCommand' if mode=='php' else 'txtCommand':pathlib.Path(sys.argv[2]).read_text()}
 page=post('diag_command.php',data).decode()
 for block in re.findall(r'<pre[^>]*>(.*?)</pre>',page,re.S):print(html.unescape(re.sub('<[^>]+>','',block)))
get('index.php?logout')
