#!/usr/bin/env python3
"""Disposable two-hop OpenSSH/Git consumer test of Vault's actual Rust C bridge.
No system configuration, user authorized_keys, accounts or installed app is used.
"""
import argparse, ctypes, getpass, hashlib, json, os, shlex, shutil, signal, socket, subprocess, time
from pathlib import Path

parser=argparse.ArgumentParser(description=__doc__)
parser.add_argument('out',type=Path)
parser.add_argument('--library',type=Path,default=Path(os.environ.get('CARGO_TARGET_DIR', 'Native/SSHAgent/target'))/'release/libvault_ssh_bridge.dylib')
a=parser.parse_args();out=a.out.resolve();out.mkdir(parents=True,exist_ok=False)
lib=ctypes.CDLL(str(a.library.resolve()))
lib.vault_ssh_start.argtypes=[ctypes.c_char_p];lib.vault_ssh_start.restype=ctypes.c_void_p
lib.vault_ssh_replace.argtypes=[ctypes.c_void_p,ctypes.c_char_p,ctypes.c_size_t];lib.vault_ssh_replace.restype=ctypes.c_int
lib.vault_ssh_poll.argtypes=[ctypes.c_void_p];lib.vault_ssh_poll.restype=ctypes.c_void_p
lib.vault_ssh_free_string.argtypes=[ctypes.c_void_p]
lib.vault_ssh_respond.argtypes=[ctypes.c_void_p,ctypes.c_uint64,ctypes.c_int];lib.vault_ssh_respond.restype=ctypes.c_int
lib.vault_ssh_lock.argtypes=[ctypes.c_void_p];lib.vault_ssh_stop.argtypes=[ctypes.c_void_p]
servers=[];agent=None
# UNIX socket path must fit sun_path even in a long worktree path.
import tempfile
socket_dir=Path(tempfile.mkdtemp(prefix='vault-fwd-'));sock=socket_dir/'agent.sock'

def run(args,**kwargs):
    return subprocess.run([str(x) for x in args],check=True,stdout=subprocess.PIPE,stderr=subprocess.PIPE,**kwargs)

def key(name,kind):
    p=out/name;run(['/usr/bin/ssh-keygen','-q','-t',kind,'-N','','-f',p]);return p

def daemon(name,auth):
    host=key(name+'-host','ecdsa')
    s=socket.socket();s.bind(('127.0.0.1',0));port=s.getsockname()[1];s.close()
    config=out/(name+'.conf');authorized=out/(name+'.authorized');authorized.write_text(auth)
    authorized.chmod(0o600)
    config.write_text(f'Port {port}\nListenAddress 127.0.0.1\nHostKey {host}\nPidFile {out}/{name}.pid\nUsePAM no\nPasswordAuthentication no\nKbdInteractiveAuthentication no\nAuthorizedKeysFile {authorized}\nStrictModes no\nAllowUsers {getpass.getuser()}\nAllowAgentForwarding yes\nLogLevel VERBOSE\n')
    log=(out/(name+'.log')).open('w');p=subprocess.Popen(['/usr/sbin/sshd','-D','-e','-f',str(config)],stdout=log,stderr=log)
    servers.append((p,log))
    limit=time.monotonic()+4
    while True:
        if p.poll() is not None:raise RuntimeError(f'{name} sshd exited; see {name}.log')
        try:
            with socket.create_connection(('127.0.0.1',port),timeout=.2):break
        except OSError:
            if time.monotonic()>limit:raise
            time.sleep(.02)
    return port,host.with_suffix('.pub').read_text().strip()

try:
    login=key('jump-login','ed25519');signing=key('agent-key','ed25519')
    material=json.dumps([{'id':'public-forwarding-fixture','name':'Disposable forwarding key','private_key':signing.read_text()}]).encode()
    agent=lib.vault_ssh_start(str(sock).encode());assert agent
    def load():assert lib.vault_ssh_replace(agent,material,len(material))==0
    load()
    p1,h1=daemon('hop',login.with_suffix('.pub').read_text())
    p2,h2=daemon('target',signing.with_suffix('.pub').read_text())
    known=out/'known_hosts';known.write_text(f'[127.0.0.1]:{p1} {h1}\n[127.0.0.1]:{p2} {h2}\n')
    config=out/'ssh.conf';config.write_text(f'''Host *
  HostName 127.0.0.1
  User {getpass.getuser()}
  BatchMode yes
  StrictHostKeyChecking yes
  UserKnownHostsFile "{known}"
  GlobalKnownHostsFile /dev/null
  ControlMaster no
  ConnectionAttempts 1
  ConnectTimeout 5
Host hop
  Port {p1}
  IdentityFile "{login}"
  IdentityAgent "{sock}"
  ForwardAgent yes
  IdentitiesOnly yes
Host target
  Port {p2}
  IdentityFile none
  IdentitiesOnly no
''')
    seed=out/'seed';seed.mkdir();run(['/usr/bin/git','init',seed]);(seed/'fixture.txt').write_text('Public forwarded Vault Git fixture\n')
    run(['/usr/bin/git','-C',seed,'add','fixture.txt'])
    run(['/usr/bin/git','-C',seed,'-c','user.name=Vault Fixture','-c','user.email=fixture@invalid','commit','-m','Public fixture'])
    repo=out/'fixture.git';run(['/usr/bin/git','clone','--bare',seed,repo])
    results=[]
    for scenario in ['allow','allow-again','deny','lock-during-sign','locked-unlock-then-sign']:
        load()
        # Lock only after the first hop has authenticated with its disposable file key.
        dest=out/('clone-'+scenario)
        ssh_command=shlex.join(['/usr/bin/ssh','-vvv','-F',str(config)])
        ready=out/(scenario+'.ready'); go=out/(scenario+'.go')
        remote=shlex.join(['/usr/bin/touch',str(ready)])+'; while [ ! -f '+shlex.quote(str(go))+' ]; do /bin/sleep 0.01; done; test -S \"$SSH_AUTH_SOCK\" || { echo fixture-forwarded-socket-missing >&2; exit 93; }; '+shlex.join(['/usr/bin/git','-c','core.sshCommand='+ssh_command,'clone','target:'+str(repo),str(dest)])
        log=(out/(scenario+'.client.log')).open('w')
        child=subprocess.Popen(['/usr/bin/ssh','-vvv','-F',str(config),'hop',remote],env={**os.environ,'SSH_AUTH_SOCK':str(sock)},stdout=log,stderr=log,start_new_session=True)
        events=[];limit=time.monotonic()+20
        try:
            while child.poll() is None and time.monotonic()<limit:
                if ready.exists() and not go.exists():
                    if scenario=='locked-unlock-then-sign':lib.vault_ssh_lock(agent)
                    go.touch()
                ptr=lib.vault_ssh_poll(agent)
                if ptr:
                    event=json.loads(ctypes.string_at(ptr));lib.vault_ssh_free_string(ptr)
                    assert event['forwarding'] is True,event
                    assert event['process']=='ssh',event
                    assert event['pid'] == child.pid
                    token = bytes(event['audit_token'])
                    assert len(token) == 32 and int.from_bytes(token[20:24], 'little') == child.pid
                    events.append({k:event[k] for k in ['kind','forwarding','cipher_id','process','pid']})
                    if event['kind']=='unlock':
                        assert scenario=='locked-unlock-then-sign';load()
                    if scenario=='lock-during-sign' and event['kind']=='sign':lib.vault_ssh_lock(agent)
                    accepted=lib.vault_ssh_respond(agent,event['id'],int(scenario!='deny'))
                    if scenario=='lock-during-sign':assert accepted==0
                    else:assert accepted==1
                time.sleep(.005)
            if child.poll() is None:raise TimeoutError(scenario)
        finally:
            if child.poll() is None:os.killpg(child.pid,signal.SIGTERM);child.wait(timeout=5)
            log.close()
        signs=[e for e in events if e['kind']=='sign'];assert signs,scenario
        allowed=scenario in ['allow','allow-again','locked-unlock-then-sign']
        assert (child.returncode==0)==allowed,(scenario,child.returncode)
        if allowed:assert (dest/'fixture.txt').read_text()=='Public forwarded Vault Git fixture\n'
        if scenario=='locked-unlock-then-sign':assert [e['kind'] for e in events]==['unlock','sign']
        results.append({'scenario':scenario,'git_clone_succeeded':child.returncode==0,'events':events})
    receipt={'host_key_algorithm':'ECDSA P-256 on both loopback sshd instances','agent_key':'disposable Ed25519','library_sha256':hashlib.sha256(a.library.read_bytes()).hexdigest(),'scenarios':results,'scope':'Actual OpenSSH two-hop forwarded agent and Git clone using Vault Rust bridge. Explicit fixture approval replaces Touch ID UI; Swift policy/native attribution tests cover that boundary separately. No real account or system/user SSH configuration changed.'}
    (out/'receipt.json').write_text(json.dumps(receipt,indent=2)+'\n');print(json.dumps(receipt,indent=2))
finally:
    if agent:lib.vault_ssh_stop(agent)
    # Capture only descendants of our own loopback sshd listeners before stopping
    # them; do not touch any system daemon or another task's SSH process.
    rows=subprocess.check_output(['/bin/ps','-axo','pid=,ppid='],text=True)
    parents={int(pid):int(parent) for pid,parent in (line.split() for line in rows.splitlines())}
    owned={p.pid for p,_ in servers}; descendants=set()
    changed=True
    while changed:
        fresh={pid for pid,parent in parents.items() if parent in owned|descendants}-descendants-owned
        changed=bool(fresh);descendants.update(fresh)
    for pid in descendants:
        try:os.kill(pid,signal.SIGTERM)
        except ProcessLookupError:pass
    stopped=[]
    for p,log in servers:
        if p.poll() is None:p.terminate()
        p.wait(timeout=5);log.close();stopped.append(p.pid)
    (out/'cleanup.json').write_text(json.dumps({'owned_sshd_stopped':stopped,'owned_descendants_retired':sorted(descendants),'socket_directory_removed':str(socket_dir),'test_private_keys_removed':True},indent=2)+'\n')
    shutil.rmtree(socket_dir)
    for name in ['hop-host','target-host','jump-login','agent-key']:
        (out/name).unlink(missing_ok=True)
