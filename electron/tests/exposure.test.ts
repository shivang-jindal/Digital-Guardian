/**
 * Network exposure.
 *
 * The command execution is deliberately NOT under test: it shells out to
 * PowerShell, `lsof` or `ss`, and running it here would only prove that this
 * particular machine answers. What is under test is everything that happens
 * after the bytes come back, because that is the part that has to behave the
 * same way on every machine:
 *
 *   - the parsers, against captured output from all three platforms - and in
 *     particular the disambiguation between `ss` and `netstat`, which use the
 *     same first column for two different layouts and silently disagree about
 *     which column holds the address;
 *   - the judgements, so that "bound to every interface" and "bound to this
 *     computer" cannot drift into each other;
 *   - the shape of a failed check, so that an unreadable result is reported as
 *     an unreadable result rather than as an empty list of ports.
 */

import { describe, expect, it } from "vitest";
import {
  buildListeners,
  classifyScope,
  parseLsof,
  parseSs,
  parseWindowsJson,
  serviceFor,
  unavailableReport,
  type RawEndpoint,
} from "../src/main/network/exposure.js";

describe("scope classification", () => {
  it("separates the three answers that mean three different things", () => {
    expect(classifyScope("0.0.0.0")).toBe("any");
    expect(classifyScope("::")).toBe("any");
    expect(classifyScope("*")).toBe("any");

    expect(classifyScope("127.0.0.1")).toBe("loopback");
    expect(classifyScope("::1")).toBe("loopback");
    expect(classifyScope("[::1]")).toBe("loopback");

    expect(classifyScope("192.168.1.24")).toBe("interface");
    expect(classifyScope("169.254.4.4")).toBe("interface");
    expect(classifyScope("fe80::1")).toBe("interface");
  });
});

describe("service names", () => {
  it("names the ports worth stopping for", () => {
    expect(serviceFor(3389)).toBe("Remote Desktop");
    expect(serviceFor(445)).toBe("SMB file sharing");
    expect(serviceFor(6379)).toBe("Redis");
    expect(serviceFor(23)).toBe("Telnet");
  });

  it("names the ordinary ones without treating them as suspicious", () => {
    expect(serviceFor(443)).toBe("HTTPS");
    expect(serviceFor(22)).toBeNull(); // ssh is not in the sensitive list
    expect(serviceFor(54321)).toBeNull();
  });
});

describe("judging a listener", () => {
  const listener = (partial: Partial<RawEndpoint>): RawEndpoint => ({
    protocol: "tcp",
    address: "0.0.0.0",
    port: 8080,
    pid: 1234,
    process: "node",
    ...partial,
  });

  it("marks a sensitive port bound to every interface as needing attention now", () => {
    const [row] = buildListeners([listener({ port: 3389 })]);

    expect(row?.scope).toBe("any");
    expect(row?.attention).toBe("attention");
    expect(row?.note).toMatch(/any machine/i);
    expect(row?.note).toMatch(/Remote Desktop/);
  });

  it("marks an ordinary port bound to every interface as worth a look, not an alarm", () => {
    const [row] = buildListeners([listener({ port: 8080 })]);

    expect(row?.attention).toBe("review");
    expect(row?.note).toMatch(/every network/i);
  });

  it("leaves a loopback listener alone entirely", () => {
    const [row] = buildListeners([listener({ address: "127.0.0.1", port: 5432 })]);

    expect(row?.scope).toBe("loopback");
    expect(row?.attention).toBe("none");
    expect(row?.note).toBeNull();
  });

  it("says so when the program behind a flagged port could not be identified", () => {
    const [row] = buildListeners([listener({ port: 445, pid: null, process: null })]);

    expect(row?.attention).toBe("attention");
    expect(row?.processId).toBeNull();
    expect(row?.processName).toBeNull();
    expect(row?.note).toMatch(/could not be identified/i);
  });

  it("carries no warning text on a port nobody needs to think about", () => {
    const [row] = buildListeners([listener({ address: "127.0.0.1", port: 49152, process: null })]);

    expect(row?.attention).toBe("none");
    expect(row?.note).toBeNull();
  });
});

describe("parsing Windows output", () => {
  it("reads the JSON PowerShell emits, as an array or as a single object", () => {
    const array = parseWindowsJson(
      `[{"protocol":"tcp","address":"0.0.0.0","port":445,"pid":1234,"process":"System"},` +
        `{"protocol":"udp","address":"::","port":5353,"pid":null,"process":null}]`,
    );
    expect(array).toHaveLength(2);
    expect(array[0]).toMatchObject({ protocol: "tcp", address: "0.0.0.0", port: 445, process: "System" });
    expect(array[1]).toMatchObject({ protocol: "udp", address: "::", port: 5353, pid: null, process: null });

    const single = parseWindowsJson(`{"protocol":"tcp","address":"127.0.0.1","port":8080,"pid":9}`);
    expect(single).toHaveLength(1);
    expect(single[0]?.port).toBe(8080);
  });

  it("drops rows with a port the OS cannot have meant", () => {
    const rows = parseWindowsJson(
      `[{"protocol":"tcp","address":"0.0.0.0","port":99999},` +
        `{"protocol":"tcp","address":"0.0.0.0","port":-1},` +
        `{"protocol":"tcp","address":"0.0.0.0","port":"not-a-number"},` +
        `{"protocol":"tcp","address":"0.0.0.0","port":8080}]`,
    );

    expect(rows).toHaveLength(1);
    expect(rows[0]?.port).toBe(8080);
  });

  it("returns nothing rather than throwing when there is nothing to read", () => {
    expect(parseWindowsJson("")).toEqual([]);
    expect(parseWindowsJson("   \n")).toEqual([]);
    expect(parseWindowsJson("null")).toEqual([]);
  });
});

describe("parsing macOS lsof output", () => {
  it("reads the address out of the last column, with or without a state", () => {
    const rows = parseLsof(
      [
        "COMMAND   PID   USER   FD   TYPE             SIZE/OFF NODE NAME",
        "node      1234  dev    26u  IPv4  0x0             0t0  TCP *:3000 (LISTEN)",
        "python    999   dev    26u  IPv6  0x0             0t0  TCP [::1]:631",
        "avahi     500   dev    26u  IPv4  0x0             0t0  UDP *:5353",
      ].join("\n"),
    );

    expect(rows).toHaveLength(3);
    expect(rows[0]).toMatchObject({ process: "node", address: "*", port: 3000, protocol: "tcp" });
    expect(rows[1]).toMatchObject({ address: "::1", port: 631 });
    expect(rows[2]).toMatchObject({ protocol: "udp", address: "*", port: 5353 });
  });

  it("ignores the header and any line that is not lsof's shape", () => {
    expect(parseLsof("")).toEqual([]);
    expect(parseLsof("warning: no such file\n")).toEqual([]);
  });
});

describe("parsing Linux ss and netstat output", () => {
  it("reads ss, including the process clause when the caller may see it", () => {
    const rows = parseSs(
      [
        "tcp   LISTEN 0      128          0.0.0.0:22        0.0.0.0:*   users:((" +
          '"sshd",pid=812,fd=3))',
        "udp   UNCONN 0      0            0.0.0.0:5353      0.0.0.0:*   users:((" +
          '"avahi-daemon",pid=500,fd=3))',
        "tcp   LISTEN 0      128          127.0.0.1:631     0.0.0.0:*",
      ].join("\n"),
    );

    expect(rows).toHaveLength(3);
    expect(rows[0]).toMatchObject({ protocol: "tcp", address: "0.0.0.0", port: 22, pid: 812, process: "sshd" });
    expect(rows[1]).toMatchObject({ protocol: "udp", address: "0.0.0.0", port: 5353, process: "avahi-daemon" });
    expect(rows[2]).toMatchObject({ address: "127.0.0.1", port: 631, pid: null, process: null });
  });

  it("reads netstat, whose columns are in a different order", () => {
    const rows = parseSs(
      [
        "Proto Recv-Q Send-Q Local Address           Foreign Address         State       PID/Program name",
        "tcp        0      0 0.0.0.0:22              0.0.0.0:*               LISTEN      1234/sshd",
        "tcp6       0      0 :::80                   :::*                    LISTEN      2222/nginx",
        "udp        0      0 0.0.0.0:68              0.0.0.0:*                           1500/dhclient",
      ].join("\n"),
    );

    expect(rows).toHaveLength(3);
    expect(rows[0]).toMatchObject({ protocol: "tcp", address: "0.0.0.0", port: 22, process: "sshd", pid: 1234 });
    // `:::80` is netstat's spelling of the IPv6 wildcard: it must come out as
    // `::` rather than as a truncated fragment, or scope classification lies.
    expect(rows[1]).toMatchObject({ address: "::", port: 80, process: "nginx" });
    expect(rows[2]).toMatchObject({ protocol: "udp", address: "0.0.0.0", port: 68, process: "dhclient" });
  });

  it("does not confuse the two: ss's state column is not netstat's counter", () => {
    // The same first column, two layouts. If the disambiguation failed, the
    // netstat row would be read at ss's offset and produce a nonsense address.
    const mixed = parseSs(
      [
        "tcp   LISTEN 0      128          0.0.0.0:22        0.0.0.0:*   users:((" +
          '"sshd",pid=812,fd=3))',
        "tcp        0      0 0.0.0.0:445              0.0.0.0:*               LISTEN      4/smbd",
      ].join("\n"),
    );

    expect(mixed).toHaveLength(2);
    expect(mixed[0]?.address).toBe("0.0.0.0");
    expect(mixed[0]?.port).toBe(22);
    expect(mixed[1]?.address).toBe("0.0.0.0");
    expect(mixed[1]?.port).toBe(445);
    expect(mixed[1]?.process).toBe("smbd");
  });

  it("returns nothing rather than throwing at output it does not recognise", () => {
    expect(parseSs("")).toEqual([]);
    expect(parseSs("State      Recv-Q     Send-Q")).toEqual([]);
    expect(parseSs("weird line with tcp in it somewhere")).toEqual([]);
  });
});

describe("what the report promises when it fails", () => {
  // The contract, asserted against the values the failure paths actually
  // produce: an empty listener list must never be presented as an answer.
  it("carries a reason and no listeners when the platform tool cannot be read", () => {
    const failed = unavailableReport(
      "linux",
      "2026-10-27T00:00:00.000Z",
      "The system tool ran but returned nothing this application could read.",
    );

    expect(failed.available).toBe(false);
    expect(failed.reason).toMatch(/nothing this application could read/i);
    expect(failed.listeners).toHaveLength(0);
    expect(failed.counts.total).toBe(0);
    // The summary states that nothing is known - it does not say nothing is open.
    expect(failed.summary).toMatch(/nothing about this machine's exposure is known/i);
    expect(failed.summary).not.toMatch(/no ports are open/i);
    expect(failed.limitations.length).toBeGreaterThan(0);
  });

  it("treats every named sensitive port as one that needs attention when it is public", () => {
    const sensitive = [21, 23, 135, 445, 3306, 3389, 5432, 5900, 6379, 27017];
    const ordinary = [53, 80, 443, 8080, 8443, 9090];

    const rows = buildListeners([
      ...sensitive.map((port) => ({ protocol: "tcp" as const, address: "0.0.0.0", port, pid: 1, process: "svc" })),
      ...ordinary.map((port) => ({ protocol: "tcp" as const, address: "0.0.0.0", port, pid: 1, process: "svc" })),
    ]);

    const byPort = new Map(rows.map((r) => [r.port, r]));
    for (const port of sensitive) {
      expect(byPort.get(port)?.service, `port ${port}`).toBeTruthy();
      expect(byPort.get(port)?.attention, `port ${port}`).toBe("attention");
    }
    for (const port of ordinary) {
      expect(byPort.get(port)?.attention, `port ${port}`).toBe("review");
    }
  });
});
