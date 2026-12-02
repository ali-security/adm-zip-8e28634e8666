"use strict";

// A zip archive can declare the same entry name twice. adm-zip kept both entries
// in its entry list but only the last one in its name lookup table, so getEntry()
// (table) and extractAllTo() (list) resolved one name to different content: an
// application that validated a file via getEntry() before extracting could approve
// one file's bytes while a different file's bytes were written to disk
// (GHSA-p634-w6r4-rjp2). Such archives are now rejected.

const assert = require("assert");
const fs = require("fs");
const pth = require("path");
const rimraf = require("rimraf");
const Zip = require("../../adm-zip");

// Build an archive whose first entry ("EVIL") and second entry ("SAFE") are both
// named `name`, by renaming the first entry (`placeholder`, same byte length) in
// its local and central headers.
function makeDuplicateArchive(name = "a.txt", placeholder = "x.txt") {
    const zip = new Zip({ noSort: true });
    zip.addFile(placeholder, Buffer.from("EVIL"));
    zip.addFile(name, Buffer.from("SAFE"));
    const buf = zip.toBuffer();

    let renamed = 0;
    let pos = buf.indexOf(placeholder);
    while (pos !== -1) {
        buf.write(name, pos);
        renamed++;
        pos = buf.indexOf(placeholder, pos + 1);
    }
    assert.strictEqual(renamed, 2, "local and central header names should both be renamed");
    return buf;
}

describe("ADM-ZIP - duplicate entry names", () => {
    const destination = pth.join(__dirname, "xxx");

    afterEach(() => rimraf.sync(destination));

    it("getEntry() rejects an archive that declares the same entry name twice", () => {
        const zip = new Zip(makeDuplicateArchive());
        assert.throws(() => zip.getEntry("a.txt"), /Duplicate entry name/);
    });

    it("getEntries() and readFile() reject the duplicate instead of picking one", () => {
        assert.throws(() => new Zip(makeDuplicateArchive()).getEntries(), /Duplicate entry name/);
        assert.throws(() => new Zip(makeDuplicateArchive()).readFile("a.txt"), /Duplicate entry name/);
    });

    it("eager loading (readEntries: true) rejects the archive while opening it", () => {
        assert.throws(() => new Zip(makeDuplicateArchive(), { readEntries: true }), /Duplicate entry name/);
    });

    it("extractAllTo() writes nothing to disk for an archive with duplicate names", () => {
        const zip = new Zip(makeDuplicateArchive());
        assert.throws(() => zip.extractAllTo(destination), /Duplicate entry name/);
        assert.strictEqual(fs.existsSync(pth.join(destination, "a.txt")), false);
    });

    it("extractAllToAsync() rejects an archive with duplicate names and writes nothing to disk", async () => {
        const zip = new Zip(makeDuplicateArchive());
        await assert.rejects(zip.extractAllToAsync(destination), /Duplicate entry name/);
        assert.strictEqual(fs.existsSync(pth.join(destination, "a.txt")), false);
    });

    it("rejects an archive that declares a __proto__ entry twice", () => {
        const zip = new Zip(makeDuplicateArchive("__proto__", "xxproto__"));
        assert.throws(() => zip.getEntries(), /Duplicate entry name/);
    });

    it("validated content can never differ from the extracted content", () => {
        // the check-then-use flow from the advisory: validate via getEntry(),
        // then extract. Either step must refuse the archive.
        const zip = new Zip(makeDuplicateArchive(), { noSort: true });
        let validated = null;
        let extracted = null;
        try {
            validated = zip.getEntry("a.txt").getData().toString();
            zip.extractAllTo(destination);
            extracted = fs.readFileSync(pth.join(destination, "a.txt")).toString();
        } catch (e) {
            assert.ok(/Duplicate entry name/.test(e.message), e.message);
        }
        assert.strictEqual(validated, null, `validated "${validated}" but extracted "${extracted}"`);
        assert.strictEqual(extracted, null);
    });

    it("archives with entry names equal to Object.prototype keys are not mistaken for duplicates", () => {
        const names = ["__proto__", "constructor", "hasOwnProperty", "toString", "valueOf", "normal.txt"];
        const zip = new Zip();
        names.forEach((name) => zip.addFile(name, Buffer.from(name)));

        const reopened = new Zip(zip.toBuffer());
        assert.deepStrictEqual(
            reopened
                .getEntries()
                .map((e) => e.entryName)
                .sort(),
            names.slice().sort()
        );
        names.forEach((name) => assert.strictEqual(reopened.readFile(name).toString(), name));
    });

    it("addFile('__proto__') does not write entry fields onto Object.prototype", () => {
        try {
            const zip = new Zip();
            assert.doesNotThrow(() => zip.addFile("__proto__", Buffer.from("x"), "a comment"));
            assert.strictEqual(Object.prototype.hasOwnProperty.call(Object.prototype, "comment"), false);
            assert.strictEqual(Object.prototype.hasOwnProperty.call(Object.prototype, "attr"), false);
        } finally {
            delete Object.prototype.comment;
            delete Object.prototype.attr;
        }
    });
});
