"use strict";

const { expect } = require("chai");
const fs = require("fs");
const os = require("os");
const pth = require("path");
const rimraf = require("rimraf");
const Zip = require("../../adm-zip");

// Regression test for CVE-2026-76845 (symlink attack):
// sanitize() only proves that the textual entry path stays under the target
// folder. A symlink that already exists inside the target folder was followed
// by mkdir()/open()/chmod() during extraction, so an archive entry such as
// "link/pwned.txt" was written (or a folder created / re-permissioned) outside
// the target folder. Extraction must refuse to go through such a symlink.

// Directory links are created as junctions: on Windows they need no special
// privilege, everywhere else the type argument is ignored.
const DIR_LINK = "junction";

// creating a file symlink on Windows may require a privilege the runner lacks
function makeLink(ctx, target, path, type) {
    try {
        fs.symlinkSync(target, path, type);
    } catch (e) {
        if (process.platform === "win32" && (e.code === "EPERM" || e.code === "EACCES")) ctx.skip();
        throw e;
    }
    expect(fs.lstatSync(path).isSymbolicLink()).to.equal(true);
}

// remove a link itself (never what it points to)
function removeLink(path) {
    let stat;
    try {
        stat = fs.lstatSync(path);
    } catch (e) {
        return;
    }
    if (!stat.isSymbolicLink()) return;
    try {
        fs.unlinkSync(path);
    } catch (e) {
        fs.rmdirSync(path);
    }
}

function archive(entries) {
    const zip = new Zip();
    entries.forEach((e) => zip.addFile(e.name, e.content === undefined ? null : Buffer.from(e.content), "", e.attr));
    return new Zip(zip.toBuffer());
}

describe("adm-zip - extraction through pre-existing symlinks (CVE-2026-76845)", function () {
    let base, root, outside, links;

    beforeEach(() => {
        base = fs.realpathSync(fs.mkdtempSync(pth.join(os.tmpdir(), "adm-zip-symlink-")));
        root = pth.join(base, "extract");
        outside = pth.join(base, "outside");
        fs.mkdirSync(root);
        fs.mkdirSync(outside);
        links = [];
    });

    afterEach(() => {
        // drop the links first so the cleanup never walks through them
        links.forEach(removeLink);
        rimraf.sync(base);
    });

    // root/link -> outside
    function linkFolder(ctx) {
        const link = pth.join(root, "link");
        links.push(link);
        makeLink(ctx, outside, link, DIR_LINK);
        return link;
    }

    // root/file.txt -> outside/victim.txt
    function linkFile(ctx) {
        const victim = pth.join(outside, "victim.txt");
        fs.writeFileSync(victim, "original");
        const link = pth.join(root, "file.txt");
        links.push(link);
        makeLink(ctx, victim, link, "file");
        return victim;
    }

    describe("extractAllTo()", () => {
        it("refuses to write a file through a symlinked folder", function () {
            linkFolder(this);
            const zip = archive([{ name: "link/pwned.txt", content: "pwned" }]);

            expect(() => zip.extractAllTo(root, true)).to.throw(/file in the way/);
            expect(fs.existsSync(pth.join(outside, "pwned.txt"))).to.equal(false);
        });

        it("refuses to create a folder through a symlinked folder", function () {
            linkFolder(this);
            const zip = archive([{ name: "link/sub/" }]);

            expect(() => zip.extractAllTo(root, true)).to.throw(/file in the way/);
            expect(fs.existsSync(pth.join(outside, "sub"))).to.equal(false);
        });

        it("refuses to overwrite a file through a symlink", function () {
            const victim = linkFile(this);
            const zip = archive([{ name: "file.txt", content: "pwned" }]);

            expect(() => zip.extractAllTo(root, true)).to.throw(/file in the way/);
            expect(fs.readFileSync(victim, "utf8")).to.equal("original");
        });

        it("refuses a relative target path containing a symlinked folder", function () {
            linkFolder(this);
            const zip = archive([{ name: "link/pwned.txt", content: "pwned" }]);

            expect(() => zip.extractAllTo(pth.relative(process.cwd(), root), true)).to.throw(/file in the way/);
            expect(fs.existsSync(pth.join(outside, "pwned.txt"))).to.equal(false);
        });
    });

    describe("extractEntryTo()", () => {
        it("refuses to write a single entry through a symlinked folder", function () {
            linkFolder(this);
            const zip = archive([{ name: "link/pwned.txt", content: "pwned" }]);

            expect(() => zip.extractEntryTo("link/pwned.txt", root, true, true)).to.throw(/file in the way/);
            expect(fs.existsSync(pth.join(outside, "pwned.txt"))).to.equal(false);
        });

        it("refuses to overwrite a single entry through a symlink", function () {
            const victim = linkFile(this);
            const zip = archive([{ name: "file.txt", content: "pwned" }]);

            expect(() => zip.extractEntryTo("file.txt", root, true, true)).to.throw(/file in the way/);
            expect(fs.readFileSync(victim, "utf8")).to.equal("original");
        });

        it("refuses to write a folder's children through a symlinked folder", function () {
            linkFolder(this);
            const zip = archive([{ name: "link/" }, { name: "link/pwned.txt", content: "pwned" }]);

            expect(() => zip.extractEntryTo("link/", root, true, true)).to.throw(/file in the way/);
            expect(fs.existsSync(pth.join(outside, "pwned.txt"))).to.equal(false);
        });
    });

    describe("extractAllToAsync()", () => {
        const mustReject = () => {
            throw new Error("extraction through a symlink should have been rejected");
        };

        it("refuses to write a file through a symlinked folder", function () {
            linkFolder(this);
            const zip = archive([{ name: "link/pwned.txt", content: "pwned" }]);

            return zip.extractAllToAsync(root, true).then(mustReject, (err) => {
                expect(err).to.be.an("error");
                expect(err.message).to.match(/file in the way/);
                expect(fs.existsSync(pth.join(outside, "pwned.txt"))).to.equal(false);
            });
        });

        it("refuses to overwrite a file through a symlink", function () {
            const victim = linkFile(this);
            const zip = archive([{ name: "file.txt", content: "pwned" }]);

            return zip.extractAllToAsync(root, true).then(mustReject, (err) => {
                expect(err).to.be.an("error");
                expect(fs.readFileSync(victim, "utf8")).to.equal("original");
            });
        });

        it("refuses to create a folder through a symlinked folder", function () {
            linkFolder(this);
            const zip = archive([{ name: "link/sub/" }]);

            return zip.extractAllToAsync(root, true).then(mustReject, (err) => {
                expect(err).to.be.an("error");
                expect(fs.existsSync(pth.join(outside, "sub"))).to.equal(false);
            });
        });

        it("refuses to change the permissions of a folder through a symlink", function () {
            linkFolder(this);
            const before = fs.statSync(outside).mode;
            const zip = archive([{ name: "link/", attr: 0o700 }]);

            return zip.extractAllToAsync(root, true, true).then(mustReject, (err) => {
                expect(err).to.be.an("error");
                expect(fs.statSync(outside).mode).to.equal(before);
            });
        });
    });

    describe("legitimate extraction still works", () => {
        const entries = [
            { name: "dir/" },
            { name: "dir/a.txt", content: "new" },
            { name: "b.txt", content: "b" }
        ];

        it("extractAllTo() overwrites regular files inside regular folders", () => {
            fs.mkdirSync(pth.join(root, "dir"));
            fs.writeFileSync(pth.join(root, "dir", "a.txt"), "old");

            archive(entries).extractAllTo(root, true);

            expect(fs.readFileSync(pth.join(root, "dir", "a.txt"), "utf8")).to.equal("new");
            expect(fs.readFileSync(pth.join(root, "b.txt"), "utf8")).to.equal("b");
        });

        it("extractAllTo() accepts a target folder that is itself a symlink", function () {
            const rootLink = pth.join(base, "rootlink");
            links.push(rootLink);
            makeLink(this, root, rootLink, DIR_LINK);

            archive(entries).extractAllTo(rootLink, true);

            expect(fs.readFileSync(pth.join(root, "dir", "a.txt"), "utf8")).to.equal("new");
            expect(fs.readFileSync(pth.join(root, "b.txt"), "utf8")).to.equal("b");
        });

        it("extractEntryTo() accepts a target folder that is itself a symlink", function () {
            const rootLink = pth.join(base, "rootlink");
            links.push(rootLink);
            makeLink(this, root, rootLink, DIR_LINK);

            archive(entries).extractEntryTo("dir/a.txt", rootLink, true, true);

            expect(fs.readFileSync(pth.join(root, "dir", "a.txt"), "utf8")).to.equal("new");
        });

        it("extractAllToAsync() accepts a target folder that is itself a symlink", function () {
            const rootLink = pth.join(base, "rootlink");
            links.push(rootLink);
            makeLink(this, root, rootLink, DIR_LINK);

            return archive(entries)
                .extractAllToAsync(rootLink, true)
                .then(() => {
                    expect(fs.readFileSync(pth.join(root, "dir", "a.txt"), "utf8")).to.equal("new");
                    expect(fs.readFileSync(pth.join(root, "b.txt"), "utf8")).to.equal("b");
                });
        });
    });
});
