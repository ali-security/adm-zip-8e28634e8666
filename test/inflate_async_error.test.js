"use strict";

const { expect } = require("chai");
const { spawnSync } = require("child_process");
const pth = require("path");
const zlib = require("zlib");
const rimraf = require("rimraf");
const Zip = require("../adm-zip");
const Utils = require("../util");

// Regression tests for CVE-2026-114102 (GHSA-8238-w5pm-2374):
// the async DEFLATE path (getDataAsync, readFileAsync, readAsTextAsync,
// extractAllToAsync) fed attacker-controlled bytes to a zlib InflateRaw stream
// without an "error" listener. A malformed payload made zlib emit "error", which
// Node re-throws as an uncaught exception on a later tick - no try/catch can stop
// it and the whole host process dies. Failures must reach the caller's callback.

const ADM_ZIP_MODULE = pth.join(__dirname, "..", "adm-zip.js");
const ENTRY_NAME = "a.txt";

const u16 = (n) => {
    const b = Buffer.alloc(2);
    b.writeUInt16LE(n >>> 0);
    return b;
};
const u32 = (n) => {
    const b = Buffer.alloc(4);
    b.writeUInt32LE(n >>> 0);
    return b;
};

// Build a single DEFLATED entry archive around the given compressed bytes, with
// well-formed headers so only the payload (or the declared fields) is hostile.
function craftDeflatedZip(compressed, declaredSize, crc, flags) {
    const name = Buffer.from(ENTRY_NAME);
    const lfh = Buffer.concat([
        u32(0x04034b50),
        u16(20),
        u16(flags),
        u16(8 /* DEFLATED */),
        u16(0),
        u16(0),
        u32(crc),
        u32(compressed.length),
        u32(declaredSize),
        u16(name.length),
        u16(0),
        name,
        compressed
    ]);
    const cd = Buffer.concat([
        u32(0x02014b50),
        u16(20),
        u16(20),
        u16(flags),
        u16(8 /* DEFLATED */),
        u16(0),
        u16(0),
        u32(crc),
        u32(compressed.length),
        u32(declaredSize),
        u16(name.length),
        u16(0),
        u16(0),
        u16(0),
        u16(0),
        u32(0),
        u32(0),
        name
    ]);
    const eocd = Buffer.concat([u32(0x06054b50), u16(0), u16(0), u16(1), u16(1), u32(cd.length), u32(lfh.length), u16(0)]);
    return Buffer.concat([lfh, cd, eocd]);
}

const PAYLOAD = Buffer.from("hello adm-zip ".repeat(64));

// final block with the reserved block type 11 -> zlib Z_DATA_ERROR ("invalid block type")
const corruptStream = () => craftDeflatedZip(Buffer.from([0x07, 0x00, 0x00, 0x00]), 16, 0, 0);
// stored block header with no data behind it -> zlib "unexpected end of file"
const truncatedStream = () => craftDeflatedZip(Buffer.from([0x00]), 16, 0, 0);
// valid stream (and crc) whose output is far larger than the declared uncompressed size
const oversizedOutput = () => craftDeflatedZip(zlib.deflateRawSync(PAYLOAD), 16, Utils.crc32(PAYLOAD), 0);
// valid stream that sets the data-descriptor flag (bit 3) but carries no descriptor
const missingDescriptor = () => craftDeflatedZip(zlib.deflateRawSync(PAYLOAD), PAYLOAD.length, Utils.crc32(PAYLOAD), 8);

// Run one async read API in a separate Node process, the way the advisory's PoC
// does: an unhandled zlib "error" event kills that process instead of the test runner.
function runIsolated(api, archive, target) {
    const script = [
        "var Zip = require(process.env.ADM_ZIP_MODULE);",
        "var zip = new Zip(Buffer.from(process.env.ADM_ZIP_ARCHIVE, 'base64'));",
        "var report = function (err) { console.log(err instanceof Error ? 'callback-error: ' + err.message : 'callback-ok'); };",
        "switch (process.env.ADM_ZIP_API) {",
        "case 'getDataAsync': zip.getEntries()[0].getDataAsync(function (data, err) { report(err); }); break;",
        "case 'readFileAsync': zip.readFileAsync(process.env.ADM_ZIP_ENTRY, function (data, err) { report(err); }); break;",
        "case 'readAsTextAsync': zip.readAsTextAsync(process.env.ADM_ZIP_ENTRY, function (data, err) { report(err); }); break;",
        "case 'extractAllToAsync': zip.extractAllToAsync(process.env.ADM_ZIP_TARGET, true, false, report); break;",
        "}"
    ].join(" ");
    const result = spawnSync(process.execPath, ["-e", script], {
        encoding: "utf8",
        timeout: 30000,
        env: Object.assign({}, process.env, {
            ADM_ZIP_MODULE: ADM_ZIP_MODULE,
            ADM_ZIP_ARCHIVE: archive.toString("base64"),
            ADM_ZIP_API: api,
            ADM_ZIP_ENTRY: ENTRY_NAME,
            ADM_ZIP_TARGET: target
        })
    });
    const lines = String(result.stdout || "")
        .split(/\r?\n/)
        .filter((line) => line.length > 0);
    return { status: result.status, stderr: String(result.stderr || ""), lines: lines };
}

// Collect every callback invocation, then settle a little later so a second
// (duplicate) invocation would be noticed too.
function collectCallbacks(start, done, check) {
    const calls = [];
    try {
        start(function () {
            calls.push(Array.prototype.slice.call(arguments));
            if (calls.length === 1) {
                setTimeout(function () {
                    try {
                        expect(calls.length, "callback must be invoked exactly once").to.equal(1);
                        check(calls[0]);
                        done();
                    } catch (e) {
                        done(e);
                    }
                }, 50);
            }
        });
    } catch (e) {
        done(e);
    }
}

describe("async DEFLATE decompression errors - CVE-2026-114102", function () {
    this.timeout(60000);

    const destination = pth.join(__dirname, "xxx_inflate_async");

    afterEach((done) => rimraf(destination, done));

    describe("a malformed stream is reported through the callback", () => {
        it("getDataAsync() passes the zlib data error to the callback", (done) => {
            const entry = new Zip(corruptStream()).getEntries()[0];
            collectCallbacks(
                (cb) => entry.getDataAsync(cb),
                done,
                ([data, err]) => {
                    expect(err).to.be.an("error");
                    expect(Buffer.isBuffer(data)).to.equal(true);
                    expect(data.length).to.equal(0);
                }
            );
        });

        it("getDataAsync() passes a truncated stream error to the callback", (done) => {
            const entry = new Zip(truncatedStream()).getEntries()[0];
            collectCallbacks(
                (cb) => entry.getDataAsync(cb),
                done,
                ([data, err]) => {
                    expect(err).to.be.an("error");
                    expect(data.length).to.equal(0);
                }
            );
        });

        it("readFileAsync() passes the zlib error to the callback", (done) => {
            const zip = new Zip(corruptStream());
            collectCallbacks(
                (cb) => zip.readFileAsync(ENTRY_NAME, cb),
                done,
                ([data, err]) => {
                    expect(err).to.be.an("error");
                    expect(data.length).to.equal(0);
                }
            );
        });

        it("readAsTextAsync() passes the zlib error to the callback", (done) => {
            const zip = new Zip(corruptStream());
            collectCallbacks(
                (cb) => zip.readAsTextAsync(ENTRY_NAME, cb),
                done,
                ([, err]) => {
                    expect(err).to.be.an("error");
                }
            );
        });

        it("extractAllToAsync() passes the zlib error to the callback", (done) => {
            const zip = new Zip(corruptStream());
            collectCallbacks(
                (cb) => zip.extractAllToAsync(destination, true, false, cb),
                done,
                ([err]) => {
                    expect(err).to.be.an("error");
                }
            );
        });

        it("extractAllToAsync() without a callback rejects its promise", () => {
            const zip = new Zip(corruptStream());
            return zip.extractAllToAsync(destination, true, false).then(
                () => {
                    throw new Error("extractAllToAsync resolved for a corrupt DEFLATE stream");
                },
                (err) => {
                    expect(err).to.be.an("error");
                }
            );
        });
    });

    describe("a missing data descriptor is reported through the callback", () => {
        it("getDataAsync() passes the descriptor error to the callback", (done) => {
            const entry = new Zip(missingDescriptor()).getEntries()[0];
            collectCallbacks(
                (cb) => entry.getDataAsync(cb),
                done,
                ([data, err]) => {
                    expect(err).to.be.an("error");
                    expect(err.message).to.match(/descriptor/i);
                    expect(data.length).to.equal(0);
                }
            );
        });
    });

    describe("output larger than the declared size never escapes the callback", () => {
        it("getDataAsync() invokes the callback exactly once", (done) => {
            const entry = new Zip(oversizedOutput()).getEntries()[0];
            collectCallbacks(
                (cb) => entry.getDataAsync(cb),
                done,
                ([data, err]) => {
                    expect(Buffer.isBuffer(data)).to.equal(true);
                    if (err) {
                        expect(err).to.be.an("error");
                        expect(data.length).to.equal(0);
                    }
                }
            );
        });
    });

    describe("a hostile archive cannot crash the host process", () => {
        const apis = ["getDataAsync", "readFileAsync", "readAsTextAsync", "extractAllToAsync"];

        apis.forEach((api) => {
            it(api + "() on a corrupt DEFLATE stream exits cleanly with the error in the callback", () => {
                const run = runIsolated(api, corruptStream(), destination);
                expect(run.stderr).to.not.match(/Unhandled 'error' event/);
                expect(run.status, run.stderr).to.equal(0);
                expect(run.lines).to.have.lengthOf(1);
                expect(run.lines[0]).to.match(/^callback-error: /);
            });
        });

        it("getDataAsync() on a truncated DEFLATE stream exits cleanly with the error in the callback", () => {
            const run = runIsolated("getDataAsync", truncatedStream(), destination);
            expect(run.status, run.stderr).to.equal(0);
            expect(run.lines).to.have.lengthOf(1);
            expect(run.lines[0]).to.match(/^callback-error: /);
        });

        it("getDataAsync() on a missing data descriptor exits cleanly with the error in the callback", () => {
            const run = runIsolated("getDataAsync", missingDescriptor(), destination);
            expect(run.status, run.stderr).to.equal(0);
            expect(run.lines).to.have.lengthOf(1);
            expect(run.lines[0]).to.match(/^callback-error: .*descriptor/i);
        });

        it("getDataAsync() on output larger than the declared size exits cleanly", () => {
            const run = runIsolated("getDataAsync", oversizedOutput(), destination);
            expect(run.status, run.stderr).to.equal(0);
            expect(run.lines).to.have.lengthOf(1);
            expect(run.lines[0]).to.match(/^callback-(ok|error: )/);
        });
    });

    describe("valid archives still decompress asynchronously", () => {
        it("getDataAsync() returns the inflated data without an error", (done) => {
            const zip = new Zip();
            zip.addFile(ENTRY_NAME, PAYLOAD);
            const entry = new Zip(zip.toBuffer()).getEntries()[0];
            collectCallbacks(
                (cb) => entry.getDataAsync(cb),
                done,
                ([data, err]) => {
                    expect(err).to.equal(undefined);
                    expect(data.equals(PAYLOAD)).to.equal(true);
                }
            );
        });

        it("readAsTextAsync() still reports a CRC mismatch through the callback", (done) => {
            const zip = new Zip(craftDeflatedZip(zlib.deflateRawSync(PAYLOAD), PAYLOAD.length, 0x12345678, 0));
            collectCallbacks(
                (cb) => zip.readAsTextAsync(ENTRY_NAME, cb),
                done,
                ([data, err]) => {
                    expect(err).to.be.an("error");
                    expect(err.message).to.match(/CRC32/);
                    expect(data.length).to.equal(PAYLOAD.length);
                }
            );
        });
    });
});
