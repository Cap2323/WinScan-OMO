"""Recompute the evidence in the report from the saved model and EMBER features.

Run from the root with: python research/report_figures.py
No network, executable samples or scanner are needed. Nothing is retrained.
"""
from pathlib import Path
import csv
import hashlib
import json

import lightgbm as lgb
import matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt
from matplotlib.ticker import FuncFormatter
import numpy as np
from sklearn.metrics import roc_curve, log_loss, precision_recall_curve
from train import metrics

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / 'research' / 'results'
DATA = ROOT / 'research' / 'data'


def read(path):
    return json.loads(path.read_text(encoding="utf-8"))


def check(condition, message):
    if not condition:
        raise ValueError(message)


def verify(path, expected):
    check(hashlib.sha256(path.read_bytes()).hexdigest() == expected, str(path))


def load_splits():
    meta = read(DATA / 'manifest.json')['splits']
    challenge = read(DATA / 'challenge-manifest.json')
    parts, seen, last = {}, set(), -1
    for name, info in [(x, meta[x]) for x in ['train','validation','test']] + [('challenge',challenge)]:
        path = DATA / (name + '.npz')
        verify(path, info['sha256'])
        with np.load(path,allow_pickle=False) as data:
            x,ids = data['X'],data['sha256']
            check(x.shape == (info['rows'],2568) and np.isfinite(x).all(),name + ': features')
            check(len(set(ids)) == len(x) == len(ids) and not seen.intersection(ids),name + ': hashes')
            seen.update(ids)
            if name != 'challenge':
                y, dates = data['y'],data['timestamp']
                check(np.bincount(y).tolist() == [info['benign'],info['malware']],name + ': labels')
                check(last < dates.min() == info['first_timestamp'] and dates.max() == info['last_timestamp'],name + ': dates')
                last = dates.max()
            else:
                y = np.ones(len(x),dtype=np.int8)
            parts[name] = x,y,ids
    return parts


def comma(v, _):
    return f'{v:g}'.replace('.',',')


def export(fig, name):
    fig.tight_layout(pad=0.55)
    fig.savefig(OUT / (name + '.png'), dpi=270, bbox_inches='tight',pad_inches=0.04)
    plt.close(fig)


def main():
    conf = read(ROOT / 'models/active.json')
    verify(ROOT / conf['model'],conf['sha256'])
    for filename,digest in read(ROOT / 'models/model-info.json')['assets'].items():
        verify(ROOT / filename,digest)
    parts = load_splits()
    own = lgb.Booster(model_file=str(ROOT / conf['model']))
    other = lgb.Booster(model_file=str(ROOT / 'models/EMBER2024_PE.model'))
    t = conf['threshold']
    Y = parts['validation'][1]
    P = own.predict(parts['validation'][0],num_threads=2)
    candidates = np.unique(np.r_[P,0.5,np.nextafter(float(P.max()),1.0)])
    def quality(cut):
        pos = P >= cut
        return float(pos[Y==1].mean()), -float(pos[Y==0].mean()), float(cut)
    best = max(q for q in (quality(v) for v in candidates if 0 < v < 1) if -q[1] <= .01)
    check(abs(t-best[2]) < 1e-12,'validation threshold')
    print('Validation: recall, -FPR, threshold =',best)
    for cut in [0.5,0.9,t,0.95,0.99]:
        print('Validation: cut, TP, FP =',cut,int(sum(P[Y==1]>=cut)),int(sum(P[Y==0]>=cut)))
    plt.rcParams.update({'font.family':'DejaVu Serif','font.size':12,'axes.spines.top':False,
        'axes.spines.right':False,'axes.grid':True,'grid.alpha':.28,'grid.linestyle':':',
        'legend.frameon':False,'axes.axisbelow':True,'axes.labelpad':6})
    colors = ['#203f68','#99411c']
    its=[1,5,*range(10,241,10)]
    fig,ax=plt.subplots(figsize=(8,3.55))
    lines=[]
    for i, (part,label) in enumerate([('train','Обучение'),('validation','Валидация')]):
        x,y,_=parts[part]
        loss=[log_loss(y,own.predict(x,num_iteration=k,num_threads=2)) for k in its]
        print(part,'first, best iteration, best loss, last:',loss[0],its[np.argmin(loss)],min(loss),loss[-1])
        ax.plot(its,loss,label=label,color=colors[i],lw=2.2,ls=['-','--'][i],marker=['o','s'][i],ms=3.5)
        lines.append(loss)
    with (OUT / 'learning_curve.csv').open('w',newline='',encoding='utf-8') as f:
        csv.writer(f).writerows([['trees','train_logloss','validation_logloss'],*zip(its,*lines)])
    ax.set(xlabel='Число деревьев',ylabel='Логарифмическая потеря',xlim=(0,244),ylim=(0,.7),xticks=range(0,241,40))
    ax.yaxis.set_major_formatter(FuncFormatter(comma))
    ax.legend(loc='upper right')
    export(fig,'learning_curve')
    x,y,ids=parts['test']
    Xc=parts['challenge'][0]
    results = read(OUT / 'metrics.json')
    challenge = read(OUT / 'challenge.json')
    with (OUT / 'test_predictions.csv').open(encoding='utf-8') as f:
        rows=list(csv.DictReader(f))
    check(list(ids)==[row['sha256'] for row in rows] and list(y)==[int(row['label']) for row in rows],'prediction index')
    fig,axs=plt.subplots(1,2,figsize=(9,4.35))
    for i,(name,model,cut,label,key) in enumerate([('own',own,t,'WinScan','own_test'),('baseline',other,.5,'EMBER2024','author_baseline_test')]):
        p=model.predict(x,num_threads=2)
        check(np.allclose(p,[float(row[name+'_score']) for row in rows],atol=1e-12,rtol=0),key + ': test')
        report=metrics(y,p,cut)
        check(all(np.allclose(v,results[key][k],atol=1e-12,rtol=0) for k,v in report.items()),key + ': metrics')
        detected=int((model.predict(Xc,num_threads=2)>=cut).sum())
        check(detected==challenge[name]['detected'],key + ': challenge')
        print(name,'TN,FP,FN,TP,challenge:',*[report[k] for k in ('tn','fp','fn','tp')],detected)
        if name == 'own':
            # prepare.py concatenates members in manifest order. No rows were
            # discarded from the supplied fixed-size test sample.
            files = [m for m in read(DATA / 'manifest.json')['members'] if m['split']=='test']
            check(sum(m['selected'] for m in files)==len(y),'member boundaries changed')
            start, groups = 0, {}
            for m in files:
                end = start+m['selected']
                groups.setdefault(m['type'],[]).extend(range(start,end))
                start = end
            with (OUT / 'by_format.csv').open('w',newline='',encoding='utf-8') as f:
                w=csv.writer(f)
                fields=['n','tp','fp','fn','tn','recall','fpr']
                w.writerow(['format']+fields)
                for typ,idx in groups.items():
                    a=metrics(y[idx],p[idx],cut)
                    w.writerow([typ]+[a[k] for k in fields])
        fpr,tpr,_=roc_curve(y,p)
        precision,recall,_=precision_recall_curve(y,p)
        for ax,a,b,point in [(axs[0],fpr,tpr,(report['fpr'],report['recall'])),(axs[1],recall,precision,(report['recall'],report['precision']))]:
            ax.plot(a*100,b*100,ls=['-','--'][i],lw=1.9,color=colors[i],label=label)
            ax.scatter(point[0]*100,point[1]*100,s=55,marker=['o','s'][i],facecolor='white',edgecolor=colors[i],zorder=4,lw=2)
    axs[0].set(xlabel='Ложные срабатывания, %',ylabel='Полнота, %',xlim=(0,5),ylim=(60,101),title='ROC')
    axs[1].set(xlabel='Полнота, %',ylabel='Точность, %',xlim=(75,100.5),ylim=(75,101),title='Precision–Recall')
    axs[0].legend(loc='lower right',fontsize=11)
    axs[1].legend(loc='lower left',fontsize=11)
    export(fig,'test_curves')
    print('All checks passed.')


if __name__ == '__main__':
    main()
