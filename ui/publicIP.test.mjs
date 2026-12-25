import { test } from "node:test";
import assert from "node:assert/strict";
import { publicIP } from "./src/publicIP.ts";

test("registration lookups accept public IPv4 and normalize IPv6", () => {
  assert.equal(publicIP(" 8.8.8.8 "), "8.8.8.8");
  assert.equal(publicIP("2606:4700:4700:0:0:0:0:1111"), "2606:4700:4700::1111");
});

test("non-public and malformed addresses stay local", () => {
  for (const ip of [
    "0.0.0.0", "127.1.2.3", "10.0.0.1", "172.31.0.1", "192.168.1.1",
    "169.254.0.1", "100.64.1.1", "100.127.255.255", "198.19.1.1",
    "192.0.2.1", "198.51.100.1", "203.0.113.1", "224.1.1.1", "255.255.255.255",
    "::", "::1", "fe80::1", "fd00::1", "ff02::1", "2001:db8::1", "3fff:123::1",
    "::ffff:192.168.0.1", "::ffff:7f00:1", "2002:7f00:1::", "64:ff9b::a00:1",
    "localhost", "127.1", "010.1.1.1", "8.8.8.256", "8.8.8.8/path", "1:2:3", "1:::1",
  ]) assert.equal(publicIP(ip), null, ip);
});
