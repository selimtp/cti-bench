# CTI-Bench v3 run (3 repetitions + independent indicators + vulnerable targets)

All commands from WSL unless marked. Lab folder: /mnt/c/Users/Selim/Desktop/Projects/suricata/suricata-lab

## 0. Package + start
    cd /mnt/c/Users/Selim/Desktop/Projects/suricata
    tar czf /tmp/lab3.tgz suricata-lab/scripts suricata-lab/data suricata-lab/rules/otx.rules
    cd suricata-lab/gcp2 && terraform apply -var "project_id=$(gcloud config get-value project)" -var enable_ids=true
    gcloud compute instances start ctibench-target ctibench-generator --zone europe-west4-a   (if stopped)
    gcloud storage cp /tmp/lab3.tgz gs://cti-bench-514918-ctibench/lab3.tgz

## 1. Generator: unpack, fetch fresh OTX, build indicator test set
    gcloud compute ssh ctibench-generator --zone europe-west4-a --tunnel-through-iap
    gcloud storage cp gs://cti-bench-514918-ctibench/lab3.tgz . && tar xzf lab3.tgz && cd suricata-lab
    export OTX_API_KEY=...        # same key as before
    bash scripts/v3_ioc_prepare.sh

## 2. Generator: 3 repetitions (~15 min each)
    nohup bash -c 'for r in 1 2 3; do bash scripts/v3_generator_rep.sh $r; done' > rep.log 2>&1 &
    tail -f rep.log

## 3. Target: vulnerable apps up
    gcloud storage cp gs://cti-bench-514918-ctibench/lab3.tgz . && tar xzf lab3.tgz && cd suricata-lab
    bash scripts/v3_vuln_target.sh up
## 4. Generator: vulnerable-target test, then 5. Target: apps down
    bash scripts/v3_vuln_generator.sh
    (target) bash scripts/v3_vuln_target.sh down

## 6. Cloud IDS off (WSL)
    terraform apply ... -var enable_ids=false
## 7. Target: offline analysis of all captures
    nohup bash scripts/v3_target_offline.sh > v3off.log 2>&1 &
## 8. WSL: collect + Cloud IDS analysis
    bash scripts/v3_collect.sh
