"use strict";

const { expect } = require("chai");
const zlib = require("zlib");
const Zip = require("../adm-zip");

// Regression test for CVE-2026-39244:
// adm-zip allocated the entry output buffer from the attacker-declared
// uncompressed size (central-directory / local-header size field) before any
// validation. A tiny crafted archive could declare a ~4 GB size and force a
// matching Buffer.alloc, OOM-killing the process. The allocation must be bound
// by the data actually present in the archive, not by the declared size.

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

// Build a single-entry zip that declares `declaredSize` uncompressed bytes while
// only carrying `content` bytes of (crc-invalid) payload.
function craftBomb(declaredSize, method, content) {
    const name = Buffer.from("a");
    const crc = 0; // deliberately wrong: alloc used to happen before the crc check
    const lfh = Buffer.concat([
        u32(0x04034b50),
        u16(20),
        u16(0),
        u16(method),
        u16(0),
        u16(0),
        u32(crc),
        u32(content.length),
        u32(declaredSize),
        u16(name.length),
        u16(0),
        name,
        content
    ]);
    const cd = Buffer.concat([
        u32(0x02014b50),
        u16(20),
        u16(20),
        u16(0),
        u16(method),
        u16(0),
        u16(0),
        u32(crc),
        u32(content.length),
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

describe("decompression bomb (declared size) - CVE-2026-39244", () => {
    const DECLARED = 3 * 1024 * 1024 * 1024; // ~3 GB, far above any plausible RSS budget

    it("does not allocate the declared size for a STORED entry", () => {
        const zip = new Zip(craftBomb(DECLARED, 0 /* STORED */, Buffer.from("A")));
        const before = process.memoryUsage().rss;
        // invalid crc -> must throw, but crucially without committing gigabytes
        expect(() => zip.getEntries()[0].getData()).to.throw(/CRC32/);
        const grewMB = (process.memoryUsage().rss - before) / (1024 * 1024);
        expect(grewMB, "RSS growth must stay bounded by real data, not declared size").to.be.below(256);
    });

    it("does not allocate the declared size for a DEFLATED entry", () => {
        const zip = new Zip(craftBomb(DECLARED, 8 /* DEFLATED */, Buffer.from([0x00])));
        const before = process.memoryUsage().rss;
        // bogus deflate stream / crc -> must throw without a huge eager allocation
        expect(() => zip.getEntries()[0].getData()).to.throw();
        const grewMB = (process.memoryUsage().rss - before) / (1024 * 1024);
        expect(grewMB, "RSS growth must stay bounded by real data, not declared size").to.be.below(256);
    });

    it("still reads a legitimate STORED entry", () => {
        const zip = new Zip();
        zip.addFile("s.bin", Buffer.from([1, 2, 3, 4, 5]));
        const round = new Zip(zip.toBuffer());
        expect([...round.readFile("s.bin")]).to.eql([1, 2, 3, 4, 5]);
    });

    it("still reads a legitimate DEFLATED entry", () => {
        const zip = new Zip();
        const payload = Buffer.from("hello world ".repeat(5000));
        zip.addFile("d.txt", payload);
        const round = new Zip(zip.toBuffer());
        expect(round.readFile("d.txt").equals(payload)).to.equal(true);
    });

    // The checks below do not rely on RSS accounting: they watch every Buffer.alloc request made while
    // the crafted entry is read and refuse anything far larger than the archive itself, so a size taken
    // from the declared header field is caught deterministically (and without committing the memory).
    describe("Buffer.alloc requests stay bounded by the archive data", () => {
        const MAX_DECLARED = 0xffffffff; // largest uncompressed size a 32-bit header field can declare (~4 GB)
        const ALLOC_LIMIT = 16 * 1024 * 1024; // the crafted archives are a few hundred bytes at most

        function trackAllocations(fn) {
            const realAlloc = Buffer.alloc;
            const stats = { largest: 0, error: null };
            Buffer.alloc = function (size) {
                if (size > stats.largest) stats.largest = size;
                if (size > ALLOC_LIMIT) {
                    throw new Error("refused oversized Buffer.alloc(" + size + ")");
                }
                return realAlloc.apply(this, arguments);
            };
            try {
                fn();
            } catch (e) {
                stats.error = e;
            } finally {
                Buffer.alloc = realAlloc;
            }
            return stats;
        }

        it("getData() on a STORED entry", () => {
            const entry = new Zip(craftBomb(MAX_DECLARED, 0 /* STORED */, Buffer.from("A"))).getEntries()[0];
            const stats = trackAllocations(() => entry.getData());
            expect(stats.largest).to.be.at.most(ALLOC_LIMIT);
            expect(stats.error).to.be.an("error");
            expect(stats.error.message).to.match(/CRC32/);
        });

        it("getData() on a DEFLATED entry with a bogus stream", () => {
            const entry = new Zip(craftBomb(MAX_DECLARED, 8 /* DEFLATED */, Buffer.from([0x00]))).getEntries()[0];
            const stats = trackAllocations(() => entry.getData());
            expect(stats.largest).to.be.at.most(ALLOC_LIMIT);
            expect(stats.error).to.be.an("error");
            expect(stats.error.message).to.not.match(/refused oversized/);
        });

        it("getData() on a DEFLATED entry with a valid stream", () => {
            const entry = new Zip(craftBomb(MAX_DECLARED, 8 /* DEFLATED */, zlib.deflateRawSync(Buffer.from("A")))).getEntries()[0];
            const stats = trackAllocations(() => entry.getData());
            expect(stats.largest).to.be.at.most(ALLOC_LIMIT);
            expect(stats.error).to.be.an("error");
            expect(stats.error.message).to.match(/CRC32/);
        });

        it("readFile(), readAsText() and test() on a STORED entry", () => {
            const zip = new Zip(craftBomb(MAX_DECLARED, 0 /* STORED */, Buffer.from("A")));

            const readFile = trackAllocations(() => zip.readFile("a"));
            expect(readFile.largest).to.be.at.most(ALLOC_LIMIT);
            expect(readFile.error).to.be.an("error");
            expect(readFile.error.message).to.match(/CRC32/);

            const readAsText = trackAllocations(() => zip.readAsText("a"));
            expect(readAsText.largest).to.be.at.most(ALLOC_LIMIT);
            expect(readAsText.error).to.be.an("error");
            expect(readAsText.error.message).to.match(/CRC32/);

            let tested;
            const test = trackAllocations(() => (tested = zip.test()));
            expect(test.largest).to.be.at.most(ALLOC_LIMIT);
            expect(test.error).to.equal(null);
            expect(tested).to.equal(false);
        });

        it("getDataAsync() on a STORED entry", () => {
            const entry = new Zip(craftBomb(MAX_DECLARED, 0 /* STORED */, Buffer.from("A"))).getEntries()[0];
            let result = null;
            const stats = trackAllocations(() => entry.getDataAsync((data, err) => (result = { data, err })));
            expect(stats.largest).to.be.at.most(ALLOC_LIMIT);
            expect(stats.error).to.be.an("error");
            expect(stats.error.message).to.match(/CRC32/);
            expect(result).to.not.equal(null);
            expect(result.err).to.be.an("error");
            expect(result.err.message).to.match(/CRC32/);
            expect(result.data.length).to.equal(1);
        });

        it("getDataAsync() on a DEFLATED entry", (done) => {
            const entry = new Zip(craftBomb(MAX_DECLARED, 8 /* DEFLATED */, zlib.deflateRawSync(Buffer.from("A")))).getEntries()[0];
            const stats = trackAllocations(() =>
                entry.getDataAsync((data, err) => {
                    try {
                        expect(err).to.be.an("error");
                        expect(err.message).to.match(/CRC32/);
                        expect(data.length).to.equal(1);
                        done();
                    } catch (e) {
                        done(e);
                    }
                })
            );
            try {
                expect(stats.largest).to.be.at.most(ALLOC_LIMIT);
                expect(stats.error).to.equal(null);
            } catch (e) {
                done(e);
            }
        });
    });
});
