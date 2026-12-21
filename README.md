# cert-sentinel

> 零依赖的 TLS 证书资产巡检工具。自己解析 ASN.1 DER,不装 `cryptography` 也能把全生命周期管起来。

[![CI](https://github.com/FrankG00144/cert-sentinel/actions/workflows/ci.yml/badge.svg)](https://github.com/FrankG00144/cert-sentinel/actions/workflows/ci.yml)
![Python](https://img.shields.io/badge/python-3.11%20%7C%203.12%20%7C%203.13-blue)
![License](https://img.shields.io/badge/license-MIT-green)

证书的过期、链不完整、SAN 漏配,是生产环境里最隐蔽也最容易致命的一类故障。做过一次「HTTPS 网关证书 SAN 不匹配导致 ERR_CERT_COMMON_NAME_INVALID」的排障之后,我把那套排查思路写成了工具:**批量探测 → 结构化解析 → 策略判定 → 多格式输出**,可以直接挂到 Prometheus 和 CI 上。

**设计目标**

- **零运行时依赖**:只用标准库,克隆下来 `python -m cert_sentinel` 就能跑。适合在内网、跳板机、甲方现场这类装不了包的环境。
- **自己解 X.509**:内置轻量 ASN.1 DER 解码器,提取有效期、SAN、签发者、签名算法、密钥长度、Basic Constraints。
- **Python 3.13 原生链信息**:调用 `SSLSocket.get_unverified_chain()`,低版本自动降级不报错。
- **可观测友好**:原生输出 Prometheus exposition format,配一条告警规则就能进现有监控。
- **CI 可集成**:`--fail-on warn|fail` 控制退出码,把证书巡检变成流水线的一道门禁。

## 它能发现什么

| 检查项 | 规则 | 级别 |
| --- | --- | --- |
| `EXPIRED` / `EXPIRING_*` | 已过期 / 进入 7 天红线 / 进入 30 天预警 | FAIL / WARN |
| `SAN_MISMATCH` | SAN 不匹配目标主机名,正确 wildcard 语义(只匹配一级) | FAIL |
| `NO_SAN` | 缺少 subjectAltName(现代浏览器已不认 CN) | WARN |
| `SELF_SIGNED` | 自签名证书 | WARN |
| `WEAK_SIGNATURE` | SHA1 / MD5 签名 | FAIL |
| `WEAK_KEY` | RSA / EC 密钥位数低于阈值(默认 2048) | FAIL |
| `OLD_TLS` | 协商到 TLSv1 / 1.1 / SSLv3 | FAIL |
| `CHAIN_SHORT` | 关键节点未收到完整证书链 | WARN |

## 快速开始

```bash
git clone https://github.com/FrankG00144/cert-sentinel.git
cd cert-sentinel

# 单目标
python -m cert_sentinel --host expiring.badssl.com

# 批目标(见 config/targets.example.json)
python -m cert_sentinel -c config/targets.json --format table --workers 16

# 给 Prometheus 抓
python -m cert_sentinel -c config/targets.json -f prometheus

# CI 门禁:出现 FAIL 就退出码 2
python -m cert_sentinel -c config/targets.json --fail-on fail
```

真实输出示例(对一张过期证书):

```
状态     目标                       到期                剩余  关键问题
------------------------------------------------------------------------------------
XX     expiring.badssl.com      2018-08-08   已过期 3052 天  已过期 3052 天;  SAN 不匹配 expiring.badssl.com
```

JSON 模式输出完整的 subject / issuer / serial / SAN / 签名算法 / 密钥位数 / findings,便于对接 CMDB 或工单系统。

## 目标清单格式

```json
{
  "targets": [
    {
      "name": "api-gateway-prod",
      "host": "api.example.com",
      "port": 443,
      "sni": "api.example.com",
      "expect_name": "api.example.com",
      "group": "production",
      "critical": true
    },
    {
      "name": "internal-ca-ocsp",
      "host": "10.0.0.12",
      "port": 8080,
      "sni": "ocsp.internal.example.com",
      "expect_name": "ocsp.internal.example.com",
      "group": "internal",
      "critical": true
    }
  ]
}
```

`host` 是 TCP 连接地址,`sni` 是 TLS 握手用的 SNI(探测 IP 时必填),`expect_name` 是期望在 SAN 中出现的主机名。三者分开,才能覆盖「IP 直连 + 域名证书」这种在政务内网常见的场景。

## 架构

详见 [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)。一句话:`scanner` 负责拿 DER → `der` 解成结构化对象 → `checks` 套策略 → `reporters` 输出,三层之间只依赖不可变数据,新增检查规则不用动输出层。

## 测试

```bash
python -m unittest discover -s tests -v
```

14 个用例,覆盖 TLV 解析、OID 解码、真实 openssl 生成证书的字段提取、密钥位数识别、过期分级、SAN 通配符匹配、弱算法告警、连接失败处理。CI 在 Python 3.11 / 3.12 / 3.13 上矩阵运行。

## 为什么不用 `cryptography`

不是不能用，是**有些环境装不了**。信创内网、客户现场跳板机、离线机房——这些恰恰是最需要证书巡检的地方。零依赖意味着 `python -m cert_sentinel` 永远可用。当然,如果你在做深度密码学分析,还是应该用 `cryptography`;本工具只解决"资产盘点 + 到期告警"这一层。

## License

MIT · Gao Chang
