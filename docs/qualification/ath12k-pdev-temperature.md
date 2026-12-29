# WMI PDEV temperature: native transport contract

The native ath12k transport can prepare a read-only temperature request after
Unified Ready. A report is an asynchronous observation, **not** completion of
a particular request: the firmware supplies neither a cookie nor a timestamp.
`last_temperature()` returns the last accepted reading for that boot, not an
estimate of its age. It returns no observation before the first valid event or
after the transport faults.

| Direction | WMI ID | TLV tag | Little-endian fixed value |
| --- | ---: | ---: | --- |
| Host → firmware | `0x4010` | 342 | zero parameter, then firmware PDEV ID (two u32s) |
| Firmware → host | `0x4008` | 343 | signed i32 Celsius, then firmware PDEV ID |

Source: [OpenWrt backports 7.2](https://sources.openwrt.org/backports-7.2.tar.zst),
SHA-256 `6ec76a4cb0988b5382b2fc5053610a56ada90b8ef6a5a4f2807cd433badb9454`.
See `drivers/net/wireless/ath/ath12k/wmi.h` (command/event ID and tag enums,
`wmi_get_pdev_temperature_cmd`, `wmi_pdev_temperature_event`) and `wmi.c`
(`ath12k_wmi_alloc_skb` zero-fills the command; the sender writes the PDEV).
The test bytes are declaration-derived vectors, not firmware captures.

`cargo test --locked -p wireless-ath12k --test wmi_temperature` negotiates the
real HTC/WMI transport in a host fixture, including Unified Ready, then checks
query bytes, credit reservation/cancellation, signed observations, route identity
and rejection without replacing the prior reading. The upper service event keeps
the original receive buffer and TX polling disposition. This does not register
a Linux hwmon device, enable polling or thermal mitigation, or establish that a
particular radio/firmware responds.
