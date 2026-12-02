"use strict";

const { expect } = require("chai");
const pth = require("path");
const zlib = require("zlib");
const rimraf = require("rimraf");
const Zip = require("../adm-zip");
const Utils = require("../util");

// Regression tests for CVE-2026-114103 (GHSA-c6fg-446q-cg94, GHSA-rcw4-f5rp-g42v):
// the output cap on DEFLATE decompression (maxOutputLength = declared uncompressed
// size, CVE-2026-39244) could be bypassed in two ways, letting a tiny archive force
// a multi-megabyte (or multi-gigabyte) allocation:
//  - the async path (getDataAsync, readFileAsync, readAsTextAsync, extractAllToAsync)
//    streams through zlib.createInflateRaw, which ignores maxOutputLength, so the
//    whole bomb was inflated and buffered no matter what size the entry declared;
//  - a declared uncompressed size of 0 dropped the cap entirely on the sync path
//    (getData, readFile, readAsText, test, extractAllTo).

const ENTRY_NAME = "a.txt";
const NODE_MAJOR = +process.versions.node.split(".")[0] || 0;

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

// Build a single DEFLATED entry archive around the given compressed bytes, with a
// valid crc and well-formed headers so only the declared size is hostile.
function craftDeflatedZip(compressed, declaredSize, crc) {
    const name = Buffer.from(ENTRY_NAME);
    const lfh = Buffer.concat([
        u32(0x04034b50),
        u16(20),
        u16(0),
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
        u16(0),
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

// A highly compressible payload: a few KB of deflate data that inflates to 4 MiB.
const BOMB = Buffer.alloc(4 * 1024 * 1024, 0x41);
const BOMB_DEFLATED = zlib.deflateRawSync(BOMB);
const BOMB_CRC = Utils.crc32(BOMB);
const bombZip = (declaredSize) => craftDeflatedZip(BOMB_DEFLATED, declaredSize, BOMB_CRC);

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

describe("decompression size cap (async and declared size 0) - CVE-2026-114103", function () {
    this.timeout(60000);

    const destination = pth.join(__dirname, "xxx_decompress_size_cap");
    const realAlloc = Buffer.alloc;

    afterEach((done) => {
        Buffer.alloc = realAlloc;
        rimraf(destination, done);
    });

    it("the crafted bomb really inflates far beyond its compressed size", () => {
        expect(BOMB_DEFLATED.length).to.be.below(64 * 1024);
        expect(zlib.inflateRawSync(BOMB_DEFLATED).length).to.equal(BOMB.length);
    });

    describe("async path enforces the declared size (GHSA-c6fg-446q-cg94)", () => {
        [1, 0].forEach((declared) => {
            it("getDataAsync() rejects a bomb declaring " + declared + " byte(s)", (done) => {
                const entry = new Zip(bombZip(declared)).getEntries()[0];
                collectCallbacks(
                    (cb) => entry.getDataAsync(cb),
                    done,
                    ([data, err]) => {
                        expect(err).to.be.an("error");
                        expect(err.message).to.match(/exceeds the declared uncompressed size/);
                        expect(Buffer.isBuffer(data)).to.equal(true);
                        expect(data.length).to.equal(0);
                    }
                );
            });
        });

        it("getDataAsync() never allocates the inflated bomb", (done) => {
            const entry = new Zip(bombZip(1)).getEntries()[0];
            let largest = 0;
            Buffer.alloc = function (size) {
                if (size > largest) largest = size;
                return realAlloc.apply(this, arguments);
            };
            collectCallbacks(
                (cb) => entry.getDataAsync(cb),
                done,
                ([data, err]) => {
                    Buffer.alloc = realAlloc;
                    expect(err).to.be.an("error");
                    expect(data.length).to.equal(0);
                    expect(largest, "no Buffer.alloc may be sized by the bomb's real output").to.be.below(BOMB.length);
                }
            );
        });

        it("readFileAsync() reports the exceeded size through the callback", (done) => {
            const zip = new Zip(bombZip(1));
            collectCallbacks(
                (cb) => zip.readFileAsync(ENTRY_NAME, cb),
                done,
                ([data, err]) => {
                    expect(err).to.be.an("error");
                    expect(err.message).to.match(/exceeds the declared uncompressed size/);
                    expect(data.length).to.equal(0);
                }
            );
        });

        it("readAsTextAsync() reports the exceeded size through the callback", (done) => {
            const zip = new Zip(bombZip(0));
            collectCallbacks(
                (cb) => zip.readAsTextAsync(ENTRY_NAME, cb),
                done,
                ([data, err]) => {
                    expect(err).to.be.an("error");
                    expect(err.message).to.match(/exceeds the declared uncompressed size/);
                    expect(data.length).to.equal(0);
                }
            );
        });

        it("extractAllToAsync() reports the exceeded size through the callback", (done) => {
            const zip = new Zip(bombZip(1));
            collectCallbacks(
                (cb) => zip.extractAllToAsync(destination, true, false, cb),
                done,
                ([err]) => {
                    expect(err).to.be.an("error");
                    expect(err.message).to.match(/exceeds the declared uncompressed size/);
                }
            );
        });

        it("getDataAsync() rejects output one byte over the declared size", (done) => {
            const payload = Buffer.from("adm-zip size cap ".repeat(4096));
            const entry = new Zip(craftDeflatedZip(zlib.deflateRawSync(payload), payload.length - 1, Utils.crc32(payload))).getEntries()[0];
            collectCallbacks(
                (cb) => entry.getDataAsync(cb),
                done,
                ([data, err]) => {
                    expect(err).to.be.an("error");
                    expect(err.message).to.match(/exceeds the declared uncompressed size/);
                    expect(data.length).to.equal(0);
                }
            );
        });
    });

    // The sync path relies on zlib's maxOutputLength, which the inflater only passes
    // on Node >= 15 (the same version gate the CVE-2026-39244 cap uses), so the
    // declared-size-0 bypass can only be exercised there.
    const itCapped = NODE_MAJOR >= 15 ? it : it.skip;

    describe("a declared size of 0 does not disable the sync cap (GHSA-rcw4-f5rp-g42v)", () => {
        itCapped("getData() refuses to inflate the bomb", () => {
            const entry = new Zip(bombZip(0)).getEntries()[0];
            let data = null;
            let error = null;
            try {
                data = entry.getData();
            } catch (e) {
                error = e;
            }
            expect(data, "the bomb must not be inflated").to.equal(null);
            expect(error).to.be.an("error");
            expect(error.message).to.not.match(/CRC32/);
        });

        itCapped("readFile(), readAsText() and test() refuse to inflate the bomb", () => {
            const zip = new Zip(bombZip(0));
            expect(() => zip.readFile(ENTRY_NAME)).to.throw();
            expect(() => zip.readAsText(ENTRY_NAME)).to.throw();
            expect(zip.test()).to.equal(false);
        });

        itCapped("extractAllTo() refuses to inflate the bomb", () => {
            const zip = new Zip(bombZip(0));
            expect(() => zip.extractAllTo(destination, true)).to.throw();
        });
    });

    describe("legitimate entries still decompress", () => {
        const EMPTY_DEFLATED = zlib.deflateRawSync(Buffer.alloc(0));

        it("getData() reads a genuinely empty DEFLATED entry declaring 0 bytes", () => {
            expect(EMPTY_DEFLATED.length).to.be.above(0);
            const entry = new Zip(craftDeflatedZip(EMPTY_DEFLATED, 0, 0)).getEntries()[0];
            const data = entry.getData();
            expect(Buffer.isBuffer(data)).to.equal(true);
            expect(data.length).to.equal(0);
        });

        it("getDataAsync() reads a genuinely empty DEFLATED entry declaring 0 bytes", (done) => {
            const entry = new Zip(craftDeflatedZip(EMPTY_DEFLATED, 0, 0)).getEntries()[0];
            collectCallbacks(
                (cb) => entry.getDataAsync(cb),
                done,
                ([data, err]) => {
                    expect(err).to.equal(undefined);
                    expect(Buffer.isBuffer(data)).to.equal(true);
                    expect(data.length).to.equal(0);
                }
            );
        });

        it("getDataAsync() reads output exactly matching the declared size across many chunks", (done) => {
            const payload = Buffer.from("adm-zip size cap ".repeat(20000));
            const entry = new Zip(craftDeflatedZip(zlib.deflateRawSync(payload), payload.length, Utils.crc32(payload))).getEntries()[0];
            collectCallbacks(
                (cb) => entry.getDataAsync(cb),
                done,
                ([data, err]) => {
                    expect(err).to.equal(undefined);
                    expect(data.equals(payload)).to.equal(true);
                }
            );
        });

        it("readFile() and readFileAsync() round-trip an archive written by adm-zip", (done) => {
            const payload = Buffer.from("hello adm-zip ".repeat(30000));
            const zip = new Zip();
            zip.addFile(ENTRY_NAME, payload);
            const round = new Zip(zip.toBuffer());
            expect(round.readFile(ENTRY_NAME).equals(payload)).to.equal(true);
            collectCallbacks(
                (cb) => round.readFileAsync(ENTRY_NAME, cb),
                done,
                ([data, err]) => {
                    expect(err).to.equal(undefined);
                    expect(data.equals(payload)).to.equal(true);
                }
            );
        });
    });
});
