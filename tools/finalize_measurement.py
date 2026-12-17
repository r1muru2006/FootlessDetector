#!/usr/bin/env python3
"""Build manifests and evaluate the preserved NT230 measurement evidence."""
from pathlib import Path
import csv
import json
import os
import shutil
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
WORKSPACE = ROOT.parent
LOADER = WORKSPACE/'FootlessLoader'
EVIDENCE = LOADER/'measurement-evidence'/'step4'
MANIFESTS = ROOT/'datasets'/'step4-manifests'
REPORTS = ROOT/'reports'/'step5'
FIELDS = ['scenario_id','run_id','label','format','path','metadata','topic','source_kind','technique','controlled_change']


def relative(path):
    return os.path.relpath(path, ROOT).replace(os.sep, '/')


def write_manifest(name, rows):
    path = MANIFESTS/(name+'.csv')
    with path.open('w', encoding='utf-8', newline='') as handle:
        writer = csv.DictWriter(handle, fieldnames=FIELDS, extrasaction='ignore', lineterminator='\n')
        writer.writeheader()
        writer.writerows(rows)
    return path


def main():
    MANIFESTS.mkdir(exist_ok=True)
    REPORTS.mkdir(exist_ok=True)
    vm_outputs = ROOT/'reports'/'step4-vm-runs'
    vm_outputs.mkdir(exist_ok=True)
    d09 = []
    for run_path in sorted((EVIDENCE/'runs').glob('*/*/run.json')):
        record = json.loads(run_path.read_text(encoding='utf-8-sig'))
        directory = run_path.parent
        if (directory/'detector.json').exists():
            shutil.copy2(directory/'detector.json', vm_outputs/(record['run_id']+'.json'))
        if record['scenario_id'] == 'D08-B02':
            continue
        d09.append({'scenario_id':record['scenario_id'],
            'run_id':record['run_id'],
            'label':record['ground_truth'], 'format':'jsonl',
            'path':relative(directory/'telemetry.jsonl'),
            'metadata':relative(directory/'telemetry-metadata.json'),
            'topic':'D09','source_kind':'vm_capture',
            'technique':record.get('source_case',''),
            'controlled_change':record.get('method',record.get('source_case',''))})
    d08_runtime = []
    for run_path in sorted((EVIDENCE/'d08-runtime').glob('*/*/run.json')):
        record = json.loads(run_path.read_text(encoding='utf-8-sig'))
        directory = run_path.parent
        d08_runtime.append({'scenario_id':record['scenario_id'],
            'run_id':record['run_id'],
            'label':'poc' if '-P' in record['scenario_id'] else 'benign',
            'format':'jsonl','path':relative(directory/'resolve.jsonl'),
            'metadata':relative(directory/'resolve-metadata.json'),
            'topic':'D08','source_kind':'vm_capture_instrumented',
            'technique':'resolver-observation','controlled_change':record['target_image']})
    d08_static = []
    samples = [('D08-B01',LOADER/'dist'/'benign_app.exe'),
        ('D08-B02',LOADER/'InjectionLab'/'bin'/'NT230_target.exe'),
        ('D08-B03',LOADER/'dist'/'benign_checksum.exe'),
        ('D08-P01',LOADER/'dist'/'footless_loader.exe'),
        ('D08-P02',LOADER/'dist'/'footless_loader_seeded.exe'),
        ('D08-P03',LOADER/'dist'/'footless_loader_module_api.exe')]
    for scenario, path in samples:
        d08_static.append({'scenario_id':scenario,'label':'poc' if '-P' in scenario else 'benign',
            'format':'pe','path':relative(path),'topic':'D08','source_kind':'pe_artifact',
            'technique':'static-api-hashing','controlled_change':path.name})
    with (ROOT/'datasets'/'manifest.csv').open(encoding='utf-8-sig',newline='') as handle:
        replay = [dict(row,topic='D09',source_kind='synthetic_replay') for row in csv.DictReader(handle) if row['format']=='jsonl']
    with (ROOT/'datasets'/'stress_manifest.csv').open(encoding='utf-8-sig',newline='') as handle:
        stress = [dict(row,topic='stress',source_kind='pe_artifact' if row['format']=='pe' else 'synthetic_replay') for row in csv.DictReader(handle)]
    manifests = {name:write_manifest(name, rows) for name,rows in [
        ('d09-vm',d09),('d08-runtime',d08_runtime),('d08-static',d08_static),('d09-replay',replay),('stress',stress)]}
    summary = {}
    for name, path in manifests.items():
        if not list(csv.DictReader(path.open())):
            summary[name] = {'status':'no_capture'}
            continue
        completed = subprocess.run([sys.executable,str(ROOT/'evaluate.py'),'--manifest',str(path),
            '--threshold','6','--window-seconds','10',
            '--out',str(REPORTS/(name+'.json')),'--markdown',str(REPORTS/(name+'.md'))],cwd=ROOT)
        if completed.returncode not in (0, 2) or not (REPORTS/(name+'.json')).exists():
            completed.check_returncode()
        result = json.loads((REPORTS/(name+'.json')).read_text())
        summary[name] = result['metrics']
        subprocess.run([sys.executable,str(ROOT/'tools'/'ablation.py'),'--manifest',str(path),
            '--threshold','6','--window-seconds','10','--out',str(REPORTS/(name+'-ablation.json')),
            '--markdown',str(REPORTS/(name+'-ablation.md'))],cwd=ROOT,check=True,stdout=subprocess.DEVNULL)
    subprocess.run([sys.executable,str(LOADER/'tools'/'merge_handover.py'),
        '--evidence',str(EVIDENCE/'runs'),'--detector-dir',str(vm_outputs),
        '--out',str(EVIDENCE/'handover.csv')],cwd=WORKSPACE,check=True)
    (REPORTS/'summary.json').write_text(json.dumps(summary,indent=2)+'\n')
    print(json.dumps(summary,indent=2))

if __name__ == '__main__':
    main()
