## RTLS

RTLS 是一个可以自动部署证书的tls代理，用于多节点的证书分发。

Let's Encrypt 的泛域名证书需要使用DNS验证，以及一些节点无法接听80、443时候也无法使用HTTP验证方式，因而难于自动部署证书。此软件可以动态动态的从一个中心证书网站更新指定的证书，由此来实现证书的分法。

### 证书中心配置

可以使用[CertDistribution](https://github.com/Catofes/CertDistribution)来作为证书中心网站。抑或一个实现了如下HTTP请求的网站。

``` GET /{{uuid}}/wait/{{cert-serial-number}} ```

该请求应该是一个阻塞调用，并在证书有更新且`serial-number`变化时候返回新证书。其中`serial-number`应为`big int`转化的10进制字符串。

### 配置示例

```json
{
  "Listen": "0.0.0.0:443",
  "CertsPath": "./certs",
  "Debug": true,
  "WebListen": "127.0.0.1:8080",
  "IdleTimeout": 300,
  "Fallback": "URL",
  "LogBufferLen": 10000,
  "Rules": [
    {
      "a.example.com": "tls://a.cert@www.google.com:443"
    },
    {
      "^(.+\\.|)b.example.com$": "tcp://b.cert@127.0.0.1:80"
    },
    {
      "^(.+\\.|)c.example.com$": "direct://www.google.com:443"
    }
  ],
  "Certs": {
    "a.cert": {
      "UUID": "d6ee5e46-d159-cccc-aaaa-bbbbbbbbbbbb"
    },
    "b.cert": {
      "UUID": "d6ee5e46-d159-cccc-aaaa-dddddddddddd"
    }
  }
}
```

可以通过配置文件中的`"CertGateway":"https://your.cert.center"`来制定证书中心网址。

`Debug` 为 `false` 或省略时，标准输出使用 JSON 格式，记录服务启停、告警和错误。设为 `true` 时，标准输出使用控制台格式，并记录每条连接的拨号、握手和隧道建立等调试信息。`/logs` 使用同样的日志级别，返回缓冲中的 JSON 日志。

`WebListen`为管理 HTTP 服务的监听地址；省略或设为空字符串时不启动。服务提供`GET /healthz`健康检查，以及`GET /logs`日志查询；日志查询可使用`n`返回最后 N 条，或使用`q`按不区分大小写的文本筛选。

`IdleTimeout`为代理隧道单个方向的空闲读取超时，单位为秒；`0`表示不设置空闲超时。`LogBufferLen`为内存中保留的日志行数；`0`或负数表示不保留内存日志。

`Rules`指定了转发规则，`key`为匹配`host`的正则表达式，`value`为目标地址， 格式为 `[protol]://[certName]@[Host]:[Port]?[ForceSNI=XXX]&[BypassSNI=true]&[CheckClientCert=true]`。 

Protol类型：
* tls即通过加密tls连接后端（会忽略证书错误）
* tcp通过tcp连接后端。
* direct直接转发所有tcp请求，不做tls的握手解析。

参数：
* `ForceSNI=XXX` 只在`protol=tls`时有效，强制指定连接后端时使用的SNI，无视`BypassSNI=true`参数
* `BypassSNI=true` 转发SNI请求，忽略`Host`中的SNI
* `CheckClientCert=true` 检查客户端证书
