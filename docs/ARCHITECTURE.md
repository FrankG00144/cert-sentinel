# 架构设计

## 分层

```
┌─────────────────────────────────────────────────────────┐
│  cli.py          参数解析 / 并发调度 / 退出码            │
├─────────────────────────────────────────────────────────┤
│  scanner.py      TCP + TLS 握手,取回 DER 与链信息       │
│  der.py          ASN.1 DER → ParsedCertificate          │
│  checks.py       ParsedCertificate + 策略 → Findings    │
│  reporters.py    Findings → table / JSON / Prometheus   │
└─────────────────────────────────────────────────────────┘
```

数据在各层之间以 dataclass 传递:`Target` → `ScanResult`(内含 `ParsedCertificate` + `Finding[]`)。没有全局状态,没有隐式副作用。

## 关键设计决策

### 1. 传输层不验信,策略层再判

`scanner` 默认 `verify_mode = CERT_NONE`。入侵检测工具有个反直觉的点:**你要审计的往往就是那些不可信的证书**——过期的、自签的、链断的。如果在握手阶段就因为验证失败而断开,恰恰拿不到最需要的数据。信任判定被推迟到 `checks` 层,用结构化的 finding 表达,而不是一个布尔值。

需要真实验证时传 `verify=True`,走系统信任库。

### 2. 手写 DER 解码的边界

X.509 是 ASN.1 DER 编码的一棵树。`read_tlv()` 读 **T**ag-**L**ength-**V**alue 三元组,`iter_tlv()` 遍历同级节点。`parse_certificate()` 沿着固定的字段偏移走:

```
Certificate SEQUENCE
├─ tbsCertificate SEQUENCE
│  ├─ version [0] EXPLICIT      (可选)
│  ├─ serialNumber INTEGER
│  ├─ signature AlgorithmIdentifier
│  ├─ issuer Name
│  ├─ validity SEQUENCE         → notBefore / notAfter
│  ├─ subject Name
│  ├─ subjectPublicKeyInfo      → 算法 + 位数
│  └─ extensions [3] EXPLICIT   → SAN / BasicConstraints / KU / EKU
├─ signatureAlgorithm
└─ signatureValue BIT STRING
```

有意不做通用 ASN.1 库:只解析运维排障需要的字段,解析失败返回 `DerError`,由 `scanner` 转成 finding。代码量可控,审计起来也清楚。RSA 位数从 modulus 的 `bit_length()` 算;EC 位数通过命名曲线 OID 查表。

### 3. SAN 通配符语义

`*.example.com` 匹配 `api.example.com`,**不**匹配 `a.b.example.com`。实现里比较点号数量:

```python
expected_l.endswith(suffix) and expected_l.count(".") == c.count(".")
```

这是 RFC 6125 的要求,也是实际排障中最容易踩的坑——很多自研网关的证书校验就是在这里出错,然后报一个看起来毫无关系的 `ERR_CERT_COMMON_NAME_INVALID`。

### 4. 并发与超时

`ThreadPoolExecutor` 默认 8 线程,每个目标独立超时。单台不可达不会拖垮整批巡检。结果收集后用 `as_completed` 聚合,最后按 group / name 排序保证输出稳定。

### 5. 可观测性输出

Prometheus exposition 暴露两个指标:

- `cert_sentinel_days_left{...}` — 到期倒计时,可以直接配 `<= 14` 告警
- `cert_sentinel_severity{...}` — 0=PASS, 1=INFO, 2=WARN, 3=FAIL

label 带 `target / group / host / port`,和 CMDB 的资产维度对齐。建议用 `node_exporter` 的 textfile collector 或 cron + pushgateway 接入。

## 扩展点

- **新检查规则**:在 `checks.evaluate()` 里加一个 `Finding(code, severity, message)`,无需改 reporter。
- **新通知渠道**:在 `reporters` 里加一个 render 函数,CLI 的 `--format` 加一个 choice。
- **新证书字段**:扩 `ParsedCertificate` dataclass,在 `parse_certificate()` 的 extensions 分支里加 OID 处理。
