from lab import *
vm=connect()
try:
 nodes=api('GET',f'projects/{PROJECT}/nodes'); links=api('GET',f'projects/{PROJECT}/links')
 sw=next(n for n in nodes if n['name']=='Switch2')
 used={e['port_number'] for l in links for e in l['nodes'] if e['node_id']==sw['node_id']}
 port=next(p for p in range(8) if p not in used)
 cloud=api('POST',f'projects/{PROJECT}/nodes',{'name':'Temporary blue setup','node_type':'cloud','compute_id':'vm','x':400,'y':300,'properties':{'ports_mapping':[{'name':'management','interface':'tapblue','port_number':0,'type':'tap'}]}})
 (WORK/'blue-setup-cloud.json').write_text(json.dumps(cloud))
 api('POST',f'projects/{PROJECT}/links',{'nodes':[{'node_id':cloud['node_id'],'adapter_number':0,'port_number':0},{'node_id':sw['node_id'],'adapter_number':0,'port_number':port}]})
 print(run(vm,'sudo ip addr add 10.10.20.254/24 dev tapblue && sudo ip link set tapblue up'))
 upload(vm,WORK/'pfctl_lab.py','/tmp/blue-pfctl.py')
 print(run(vm,'python3 /tmp/blue-pfctl.py backup /home/gns3/blue-before.xml'))
finally:vm.close()
