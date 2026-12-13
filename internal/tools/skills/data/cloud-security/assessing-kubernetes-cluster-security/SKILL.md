---
name: assessing-kubernetes-cluster-security
description: Assessing Kubernetes cluster and workload security during authorized reviews — control-plane
  and node exposure, RBAC and service-account privilege, pod security and escapes, secrets handling,
  network policy, and CIS benchmarks — using kube-bench, kube-hunter, kubescape and kubectl, separating
  config review from active in-cluster testing.
domain: cybersecurity
subdomain: cloud-security
tags:
- kubernetes
- container-security
- cloud-security
- rbac
version: '1.0'
author: Enigma Security specialist layer (D)
license: Apache-2.0
---

# Assessing Kubernetes Cluster Security

## When to Use

- During an authorized review of a Kubernetes cluster (managed or self-hosted) or its manifests.
- When the engagement profile is **D — Cloud, Kubernetes and Container Security** and the target is
  a cluster rather than a cloud account or a standalone image.

## Scope + authorization — read first

- Distinguish **config review** (reading manifests/benchmarks with read access) from **active
  in-cluster testing** (deploying pods, attempting escapes, exercising RBAC). Active testing needs
  explicit authorization and should target a non-production cluster; destructive actions need
  approval.
- Credentials/kubeconfig are supplied at runtime; without cluster access this is a manifest/IaC
  review, not a cluster assessment — say so, don't claim a completed cluster test.
- The external exposure check (kube-hunter remote) is active scanning; keep it in scope.

## Prerequisites (verify against the tool registry)

- **kubectl** (+ a scoped kubeconfig): enumeration and read checks.
- **kube-bench**: CIS Kubernetes Benchmark for control-plane/node config.
- **kube-hunter**: discovers reachable cluster attack surface (remote or in-cluster).
- **kubescape**: posture scanning against frameworks (NSA, MITRE, CIS) incl. RBAC + workload.
- **Trivy** (profile I/D overlap): image + IaC/misconfig scanning.

## Methodology

### 1. Enumerate (read-only)

```bash
kubectl version --short; kubectl get nodes -o wide
kubectl get ns; kubectl get pods,svc,ingress -A
kubectl api-resources --verbs=list --namespaced -o name   # what this identity can see
kubectl auth can-i --list                                  # this identity's effective rights
```

Record cluster version (EoL?), node OS/runtime, exposed Services/Ingress, and — critically — what
the supplied identity can do.

### 2. RBAC + service-account privilege

```bash
kubectl get clusterrolebindings,rolebindings -A -o wide
kubescape scan framework nsa --format json           # includes RBAC + privilege findings
```

Flag: wildcard verbs/resources, `cluster-admin` bound broadly, `system:anonymous`/`authenticated`
over-granted, service accounts auto-mounting tokens with cluster-wide rights, and any
`escalate`/`bind`/`impersonate`/secrets-read grants that enable privilege escalation.

### 3. Pod security + escapes

Review workloads for: `privileged: true`, `hostPID/hostNetwork/hostIPC`, hostPath mounts (esp.
`/`, docker.sock, `/var/run`), added dangerous capabilities (`SYS_ADMIN`), running as root, no
`securityContext`/seccomp, and missing Pod Security Standards/admission control. Each is a path to
node compromise. Only DEMONSTRATE an escape with approval on a non-prod cluster.

### 4. Secrets + network

```bash
kubectl get secrets -A              # are secrets plentiful / unencrypted at rest?
kubectl get networkpolicies -A      # default-allow (none) is a finding
```

Flag secrets in env/plaintext ConfigMaps, no etcd encryption-at-rest, and flat networking (no
NetworkPolicies → any pod can reach any pod/the API/metadata).

### 5. Benchmarks + exposure

```bash
kube-bench run --targets master,node,etcd,policies     # CIS config
kube-hunter --remote <api-or-node>                      # reachable attack surface (active)
```

## Confirming Findings

- A permissive RBAC binding or privileged pod spec is a confirmed config finding from read access;
  exercising it (token theft → API access, pod escape → node) is a separate approval-gated proof.
- Distinguish a scanner flagging a control from a demonstrated impact; quote the exact
  binding/manifest/field as evidence.

## Evidence Requirements

- Cluster version + access level, `can-i` output, the offending RBAC bindings/manifests, benchmark
  and kubescape results, and any approved demonstration (before/after).

## Reporting

Manifest vocabulary (OK / NONZERO / TIMEOUT / SKIPPED). Separate: config reviewed vs. actively
tested; tool installed → executed → finding → demonstrated. List what access/authorization was
missing (no kubeconfig, prod-only, no approval for escape proof).

## Known Limitations

- Managed control planes (EKS/GKE/AKS) hide master/etcd — kube-bench node/policy checks still
  apply; note the control-plane gap.
- Without cluster credentials, only manifest/IaC review is possible.
- Live escape/RBAC-abuse proofs are approval- and environment-gated; report the weakness without
  the exploit when those are absent.
