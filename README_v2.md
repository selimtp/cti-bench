# CTI-Bench v2 – how to run

## 0. Package (WSL)
    cd /mnt/c/Users/Selim/Desktop/Projects/suricata
    tar czf /tmp/lab2.tgz suricata-lab/scripts suricata-lab/data suricata-lab/rules/otx.rules suricata-lab/suricata-lib/rules/suricata.rules

## 1. Cloud (WSL, folder suricata-lab/gcp2)
    terraform init
    terraform apply -var "project_id=$(gcloud config get-value project)" -var enable_ids=true
    # Cloud IDS endpoint takes ~20 min. Outputs: bucket, ssh_target, ssh_generator

## 2. Copy the package to both VMs (WSL)
    gcloud compute scp /tmp/lab2.tgz ctibench-target:~ --zone europe-west4-a --tunnel-through-iap
    gcloud compute scp /tmp/lab2.tgz ctibench-generator:~ --zone europe-west4-a --tunnel-through-iap

## 3. Target VM
    tar xzf lab2.tgz && cd suricata-lab && bash scripts/v2_target_start.sh

## 4. Generator VM (once, ~15-25 min)
    tar xzf lab2.tgz && cd suricata-lab
    nohup bash scripts/v2_generator_run.sh 10.10.0.10 > gen.log 2>&1 &  ; tail -f gen.log
    gcloud storage cp -r results/v2 <bucket>/

## 5. Target VM: offline analysis of the live capture, then CIC-IDS2017 (long)
    gcloud storage cp <bucket>/v2/* results/v2/
    bash scripts/v2_target_offline.sh
    nohup bash scripts/v2_cic.sh > cic.log 2>&1 & ; tail -f cic.log
    gcloud storage cp -r results/v2 <bucket>/

## 6. WSL: collect + Cloud IDS log, then destroy
    bash scripts/v2_collect.sh <bucket>
    terraform destroy -var "project_id=$(gcloud config get-value project)" -var enable_ids=true
