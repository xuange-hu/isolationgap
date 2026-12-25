# isolationgap


[![ci](https://github.com/xuange-hu/isolationgap/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/xuange-hu/isolationgap/actions/workflows/ci.yml) [![v1](https://img.shields.io/badge/tag-v1-blue)](https://github.com/xuange-hu/isolationgap/releases/tag/v1)

**租户之间的隔离靠「资源标签 + 访问策略」两道门。isolationgap 用资源×主体矩阵找出「能跨租户读」的那个交叉点。** 零依赖 Python 3.10+；text/json 双出口共用同一份 Report；每条结论带可复核证据。

## 三步跑通

```bash
cd isolationgap
python -m pip install "isolationgap @ git+https://github.com/xuange-hu/isolationgap@v1"
python -m isolationgap --matrix config/matrix.json
python -m isolationgap --matrix config/matrix.json --format json
python -m isolationgap --matrix config/matrix.json --fail-on critical
```

第一条命令输出：

```text
isolationgap report
  scanned   : 4
  findings  : 3
  [critical] IG001 matrix.json:1 cross-tenant read allowed
             evidence: t1-user(t1) -> t2/doc(t2) allow=['read']
  [high    ] IG003 matrix.json:2 wildcard principal in policy
             evidence: wildcard principal on shared/blob
  [medium  ] IG004 matrix.json:1 shared credential across tenants
             evidence: k1 in tenants=['t1', 't2']
```

## 规则表

| ID | 严重度 | 判据 |
|---|---|---|
| IG001 | critical | a principal can read a resource tagged for another tenant |
| IG002 | high | resource has no tenant tag, making isolation unverifiable |
| IG003 | high | access policy uses wildcard principal |
| IG004 | medium | one credential appears in multiple tenants |

## 设计要点

- A principal's tenant is compared with the resource's tenant for every allow policy.
- A mismatch on read/write is critical — that is the cross-tenant isolation break.
- Untagged resources are high because isolation cannot be proven without a tag.
- Wildcard principals and shared credentials are independent structural signals.

## 输出契约

- 零命中必须写 note，明确「未命中 ≠ 安全」。
- 解析失败写 errors，不静默跳过。
- text/json 只消费同一个 Report，格式化阶段禁止二次筛选。
- `--fail-on` 控制 findings 退出码；`none` 对 findings 恒为 0；解析或 I/O 错误固定退出 2。

## 热点交叉

2026-12 CVE-2026-133450 AutoGPT（跨工作区读他人 bot 内容）+ Docker Sandboxes 沙箱隔离缺口。与 tenantbind(v8) 的绑定事件流不同：这里审静态的隔离矩阵。

## 许可

MIT — xuange-hu
