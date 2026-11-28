# Demo lab with Containerlab

Spin up two virtual MikroTik routers and point NetGuard at them - no real
hardware needed.

## 1. Build the RouterOS image

MikroTik CHR is freely downloadable; package it for containerlab with
[vrnetlab](https://github.com/vrnetlab/vrnetlab/tree/master/routeros):

```bash
git clone https://github.com/vrnetlab/vrnetlab
cd vrnetlab/routeros
# download chr-7.16.vmdk from https://mikrotik.com/download into this folder
make
```

## 2. Start the lab

```bash
cd docs/containerlab
sudo containerlab deploy -t netguard-lab.clab.yml
```

## 3. Point NetGuard at it

```yaml
# inventory/devices.yaml
devices:
  - name: mt1
    host: clab-netguard-lab-mt1   # or the node's management IP
    vendor: mikrotik
  - name: mt2
    host: clab-netguard-lab-mt2
    vendor: mikrotik
```

```bash
# .env
NETGUARD_USERNAME=admin
NETGUARD_PASSWORD=admin
```

```bash
netguard backup
netguard audit --format html --output report.html
```

## 4. Tear down

```bash
sudo containerlab destroy -t netguard-lab.clab.yml
```
