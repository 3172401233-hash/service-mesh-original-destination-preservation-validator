# service-mesh-original-destination-preservation-validator

验证原始目标、代理链和路由保持。

服务网格中，连接经过 REDIRECT/TPROXY/DNAT 重定向和多跳代理后，后端往往
丢失 original destination（原始访问的域名/IP 和端口）；部分连接靠
PROXY protocol 传递、部分靠 socket option（`SO_ORIGINAL_DST` /
`IP6T_SO_ORIGINAL_DST`）恢复，两条路径结果不一致时，返回路由也随之
不一致。本项目实现一个**原始目标校验器**：给定连接五元组、重定向规则、
代理头、socket 选项、路由表和响应，计算每个后端实际看到的原始目标，
输出丢失字段、错误路由和修复顺序。

## 重要说明：纯模拟，不建立真实连接

本校验器是**纯计算模型**：不打开任何 socket、不发送任何报文、不连接
任何真实后端。所有输入（五元组、重定向、PROXY 头字节、socket 选项、
路由、响应）都是内存中的数据对象，校验器在其上模拟数据面语义并输出
诊断报告。PROXY protocol 的解析/构造也只是字节编解码
（`original_dst/proxyproto.py`）。

## 环境

- Python 3.8.2+（仅标准库，无第三方依赖）

## 运行

```bash
python -m unittest        # 运行全部测试
python -m original_dst    # 运行内置演示场景
```

## 输入模型（`original_dst/models.py`）

- `FiveTuple`：连接五元组（协议、源/目的 IP 与端口），支持 IPv4/IPv6。
- `RedirectRule`：重定向规则（`REDIRECT` / `TPROXY` / `DNAT`），可按
  协议、目的前缀、目的端口匹配，并执行端口重写或地址重写。
- `ProxyHop`：代理链中的一跳（或后端自身），描述是否接受/发出
  PROXY protocol（v1/v2）、`trusted_sources` 信任边界、是否查询
  original-dst socket 选项及选项名。
- `Route`：目的前缀 + 端口 → 后端 的路由表项（最长前缀匹配）。
- `Response`：模拟的响应，其源地址必须等于原始目的地址，否则反向
  NAT 无法还原，返回路由不一致。
- `Scenario`：以上全部 + 客户端注入的 PROXY 头（用于头伪造检测）。

## 校验流程（`original_dst/validator.py`）

1. 按序应用重定向规则，得到重写后目标；命中规则则 conntrack 记录原始
   目标，socket 选项可恢复。
2. 沿代理链逐跳处理：PROXY 头的信任边界校验（非信任来源 →
   `HEADER_SPOOF`）、socket 选项族匹配（IPv4 用 `SO_ORIGINAL_DST`，
   IPv6 用 `IP6T_SO_ORIGINAL_DST`，错配 → `SOCKOPT_FAMILY_MISMATCH`）。
3. 后端观察：每跳的恢复结果（PROXY 头 / socket 选项 / 重写值）决定
   后端看到的原始目标与客户端源。
4. 路由比对：以恢复后的目标查路由表，与按原始目标应去的后端对比，
   不一致 → `WRONG_ROUTE`。
5. 响应回程校验：响应源地址不等于原始目标 →
   `RETURN_ROUTE_INCONSISTENT`。

## 输出（`Report`）

- `backend_observations`：每个后端看到的原始目标、客户端源、恢复途径。
- `lost_fields`：丢失字段（`dst_ip` / `dst_port` / `src_ip` / `src_port`）。
- `wrong_routes`：错误路由描述。
- `findings`：全部诊断（含严重级别），涵盖 `HEADER_SPOOF`、
  `MALFORMED_HEADER`、`UNEXPECTED_HEADER`、`SOCKOPT_FAMILY_MISMATCH`、
  `SOCKOPT_UNAVAILABLE`、`MECHANISM_MISMATCH`、`CHAIN_BREAK`、
  `PORT_CONFLICT`、`WRONG_ROUTE`、`LOST_FIELD`、
  `RETURN_ROUTE_INCONSISTENT`。
- `repair_order`：修复顺序——先信任边界（头伪造），再恢复机制
  （socket 选项族 / 机制统一），再重定向与链路端口，最后路由与回程。

## 测试覆盖（`tests/`）

- 多跳代理链（v1/v2 头逐级传递，保持原始目标与客户端源）。
- PROXY protocol 编解码：IPv4/IPv6 往返、`UNKNOWN`、`LOCAL`、截断与
  畸形头。
- 头伪造：客户端注入伪造 PROXY 头、信任边界内外的不同处理。
- 端口重写与端口冲突：REDIRECT 端口重写、路由端口冲突、监听端口冲突、
  链断裂（重定向端口与首跳监听不一致）。
- IPv6 socket 选项族错配、无 conntrack 时选项不可用。
- 错误路由与恢复后路由还原、响应回程不一致、修复顺序排序。
