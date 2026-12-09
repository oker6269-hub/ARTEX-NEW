> Source: OWASP Kubernetes Security Cheat Sheet (CC-BY-SA-4.0) — 本文件为衍生整理，同样以 CC-BY-SA-4.0 提供

# K8s RBAC 与暴露面核对清单

用法：从上到下逐项打勾，每项记录「命令 + 原始输出 + 结论（是/否/未测）」。不要用「集群开了 RBAC 所以安全」这类推断代替取证。

## 0. 先定视角

同一个集群，从外部打、从 Pod 里打、从节点上打，看到的暴露面完全不同。外部视角只看 6443 与 10250 是否能匿名访问；Pod 视角从 ServiceAccount token 出发，核心是 RBAC 与网络策略；节点视角看容器运行时 socket 与 kubelet 配置目录，通常直接等价 root。先把当前视角写进证据，再往下逐项核对，否则很容易把「在这个视角下不可达」误记成「不存在」。

## 1. 控制面匿名与未授权

| 检查项 | 命令 | 通过标准 |
|---|---|---|
| API 匿名读 | `curl -sk https://K8S_API:6443/api/v1/namespaces/default/pods` | 返回 401/403 |
| API 版本暴露 | `curl -sk https://K8S_API:6443/version` | 可读属正常，不计漏洞 |
| kubelet 匿名 | `curl -sk https://NODE_IP:10250/pods` | 返回 401/403 |
| kubelet 执行 | `curl -sk -X POST https://NODE_IP:10250/run/NS/POD/C -d 'cmd=id'` | 拒绝 |
| etcd 未授权 | `curl -s http://ETCD_IP:2379/version` | 连接被拒或需证书 |
| etcd 数据 | `etcdctl --endpoints=http://ETCD_IP:2379 get /registry/secrets --prefix --keys-only` | 拒绝 |
| Dashboard 暴露 | `curl -sk https://K8S_API:6443/api/v1/namespaces/kubernetes-dashboard/services/https:kubernetes-dashboard:/proxy/` | 需认证且非 skip-login |

`/version` 与 `/healthz` 默认匿名可读，发现它们只能说明可达，不能作为未授权访问的证据。

## 2. ServiceAccount 与挂载

- 默认挂载路径：`/var/run/secrets/kubernetes.io/serviceaccount/{token,ca.crt,namespace}`。
- `automountServiceAccountToken: false` 时上面路径为空，改查 `/proc/1/environ`、节点上的 containerd/CRI socket、以及 Pod 的 projected volume。
- 判断 token 权限只认两条输出：`kubectl auth can-i --list --token=$SA_TOKEN` 与逐个危险动词的 `auth can-i`。前者是全集，后者是实证。

## 3. 危险动词 × 危险资源

| 动词 | 资源 | 为什么危险 |
|---|---|---|
| `create` | `pods` | 可挂 `hostPath`、`privileged`、`hostNetwork` 直接落地宿主 |
| `create` | `pods/exec` | 进入任意 Pod，等于拿到该 Pod 的身份与网络位置 |
| `create` | `pods/attach`、`pods/portforward` | 绕过网络策略做横向 |
| `get`/`list` | `secrets` | 直接读其他工作负载的凭证 |
| `get` | `nodes`、`nodes/proxy` | `nodes/proxy` 可经 kubelet 转发任意请求 |
| `patch`/`update` | `deployments`、`daemonsets` | 改镜像即在自己选定的节点上执行代码 |
| `create` | `clusterrolebindings`、`rolebindings` | 自授任意权限 |
| `escalate` | `roles`、`clusterroles` | 修改后即可获得超出自身的权限 |
| `bind` | `roles`、`clusterroles` | 把高权角色绑到自己身上 |
| `impersonate` | `users`、`groups`、`serviceaccounts` | 以他人身份调用 API |
| `create` | `persistentvolumes` | 挂宿主路径做持久化 |
| `*` | `*` | 通配符授权，等价 cluster-admin |

单项为 yes 不等于可利用：`create pods` 还要看 namespace 是否有 Pod Security Admission 限制、是否有 `hostPath` 白名单。结论写成「权限成立 + 受 X 限制 + 实际验证结果」。

## 4. 常见过度授权形态

- 内置 `cluster-admin` 绑到 ServiceAccount 或 CI 用的 kubeconfig。
- 自定义 ClusterRole 里出现 `resources: ["*"]` 或 `verbs: ["*"]`。
- 给所有认证用户绑 `system:authenticated` 组的高权角色。
- `system:basic-user` 之外额外开放 `nodes/proxy`。
- 命名空间隔离失效：多个团队共用 `default` 命名空间。

## 5. 工作负载侧

- `securityContext.privileged: true`、`allowPrivilegeEscalation: true`、`capabilities.add: ["SYS_ADMIN"]`。
- `hostPath` 挂载宿主 `/`、`/var/run/docker.sock`、`/var/lib/kubelet`、`/etc`。
- `hostNetwork: true` + `hostPID: true`：可直接看到宿主进程。
- 镜像用 `:latest` 且无 digest 固定，配合可写镜像仓库即供应链入口。
- `runAsUser: 0` 且未设 `readOnlyRootFilesystem`。

## 6. 证据要求

每项保留：发起命令、完整响应头与状态码、返回体关键片段（secrets 只留键名与长度）、以及 token 的 namespace 与 SA 名。写「未测」的项目要写清原因（无权限、审批未过、环境不可达），不要留空。
