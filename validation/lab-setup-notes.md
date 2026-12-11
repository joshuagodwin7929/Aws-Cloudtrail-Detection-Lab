# Lab Setup Notes

Problems I hit getting the data into my SIEM, and what I did about each.

## 1. The SIEM disk was 91% full

`df -h` showed `/` at 91% with 1.7 GB free. Elasticsearch stops placing new data on a node at 90% disk, and at 95% it makes every index read-only, which would also have broken logging for my AD lab.

![91% full](evidence/01-lab-prep/01-disk-91-percent-full.png)

The volume group had no free space and the whole virtual disk was only 20 GB. Docker could have freed about 2.3 GB, which wasn't enough.

![no free space](evidence/01-lab-prep/02-no-free-lvm-space-20gb-disk.png)

VMware's Expand button was greyed out. The disk file was `Ubuntu 64-bit-000001.vmdk`, and the `-000001` meant the VM was running on a snapshot, which blocks expanding the disk.

![expand greyed out](evidence/01-lab-prep/03-vmware-expand-greyed-out-snapshot.png)

Rather than delete the snapshot, I added a second 40 GB disk. My first attempt didn't save because I closed the settings window without clicking OK. On the second try, `sdb` showed up:

![sdb visible](evidence/01-lab-prep/04-new-40gb-disk-sdb-visible.png)

Then I joined it to the root volume:

```bash
sudo pvcreate /dev/sdb
sudo vgextend ubuntu-vg /dev/sdb
sudo lvextend -r -l +100%FREE /dev/ubuntu-vg/ubuntu-lv
```

`/` went from 18 GB to 58 GB, 27% used, with no data lost.

![58 GB](evidence/01-lab-prep/05-lvm-extended-to-58gb.png)

The old snapshot no longer matches this layout, so reverting to it would undo the change.

## 2. The stack didn't come back after a reboot

After the reboot `docker compose ps` was empty, because the containers have no restart policy. `docker compose up -d` brought them back. Cluster health was yellow, which is normal on a single node: the 30 unassigned shards are replicas that can't sit on the same node as their primary.

![cluster yellow](evidence/01-lab-prep/06-elastic-cluster-yellow-single-node.png)

Fixed on 11 Dec 2026: added `restart: unless-stopped` to each service. After a reboot all three containers came back on their own.

## 3. The download failed on DNS

`curl` failed with `Could not resolve host`. The VM's only DNS server is my domain controller, and the DC was off. Powering it on fixed it.

![DNS failure](evidence/01-lab-prep/07-dataset-download-dns-failure.png)
![downloaded](evidence/01-lab-prep/08-dataset-downloaded-20-files.png)

My SIEM depended on my DC for DNS, so a DC outage cut off its updates and lookups. Fixed on 11 Dec 2026: I added 8.8.8.8 as a second nameserver in netplan, after the DC so internal names still resolve, and disabled cloud-init network config so the change survives reboots.

## 4. Ingestion

I looked at the raw file before loading it. File 00 has 100,000 events.

![jq](evidence/02-raw-logs/01-jq-100000-records-first-event.png)

![template v1](evidence/03-ingestion/01-index-template-v1.png)
![200,000 lines](evidence/03-ingestion/02-bulk-ndjson-200000-lines.png)
![20 chunks](evidence/03-ingestion/03-split-into-20-chunks.png)

The first load returned `errors: true` on 11 of 20 chunks. That doesn't mean a chunk failed, only that at least one event in it was rejected.

![partial errors](evidence/03-ingestion/04-bulk-load-partial-errors.png)

Two problems showed up at once. I sent chunk 00 to a test index to read the errors: every rejected event failed on `apiVersion`, which Elasticsearch had guessed was a date. And the count was 199,902, because the load had run twice.

![apiVersion error and duplicates](evidence/03-ingestion/05-apiversion-date-error-and-199902-duplicates.png)

I deleted the index, turned off `date_detection`, mapped `apiVersion` as keyword, and loaded once. Every chunk loaded with 0 failures and the count was exactly 100,000.

![template v2](evidence/03-ingestion/06-index-template-v2-date-detection-off.png)
![clean load](evidence/03-ingestion/07-clean-load-100000.png)
![Discover](evidence/03-ingestion/08-kibana-discover-100000-hits.png)
