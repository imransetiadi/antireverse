// Slice 47: a page is read as a browser's tokenizer reads it, as far as Harden needs it.
import { describe, expect, it } from "vitest";
import { decodeReferences, tagsOf } from "../src/html.ts";

const seen = (html: string) =>
  tagsOf(html).map((tag) => `${tag.name} ${[...tag.attributes].map(([name, value]) => `${name}=${value}`).join(" ")}`);

describe("the tags of a page", () => {
  it("are script, link and base, with their attributes as a browser reads them", () => {
    expect(
      seen(
        `<!doctype html><html><head><BASE HREF=/app/ ><link rel='a b' href="x.css"><script src=a.js defer></script>`,
      ),
    ).toEqual(["base href=/app/", "link rel=a b href=x.css", "script src=a.js defer="]);
    // The first of a name counts; `/` between attributes is nothing; a reference is the character it stands for.
    expect(
      seen(`<script src="a.js" src="b.js"/ type = module data-x='1 > 0' title="&#x41;&amp;&#66;&unknown;"></script>`),
    ).toEqual(["script src=a.js type=module data-x=1 > 0 title=A&B&unknown;"]);
    expect(seen(`<script =odd src=a.js></script>`)).toEqual(["script =odd= src=a.js"]);
    expect(seen(`<p>1 < 2 and <3</p><script src="a.js"></script>`)).toEqual(["script src=a.js"]);
  });

  it("are not what stands in a comment, in a text, or in the text of a script", () => {
    for (const html of [
      `<!-- <script src="a.js"></script> -->`,
      `<!--> <script src="a.js"></script> -->`.replace("<!-->", "<!-- >"),
      `<textarea><script src="a.js"></script></textarea>`,
      `<TITLE><script src="a.js"></script></TITLE>`,
      `<style><script src="a.js"></script></style>`,
      `<noscript><script src="a.js"></script></noscript>`,
      `<xmp><script src="a.js"></script></xmp>`,
      `<plaintext><script src="a.js"></script>`,
      `<a title="<script src='a.js'></script>">`,
      `</p title="<script src='a.js'></script>">`,
      `<!doctype html "<script src='a.js'>"`,
    ]) {
      expect(seen(html), html).toEqual([]);
    }
    expect(seen(`<script>document.write('<script src="a.js"><\\/script>')</script>`)).toEqual(["script "]);
  });

  it("a comment ends where a browser ends it", () => {
    expect(seen(`<!--><script src="a.js"></script>`)).toEqual(["script src=a.js"]);
    expect(seen(`<!---><script src="a.js"></script>`)).toEqual(["script src=a.js"]);
    expect(seen(`<!-- a --!><script src="a.js"></script>`)).toEqual(["script src=a.js"]);
    expect(seen(`<!-- a -- b --><script src="a.js"></script>`)).toEqual(["script src=a.js"]);
    expect(seen(`<!-- never ended <script src="a.js"></script>`)).toEqual([]);
    expect(seen(`<? a ?><script src="a.js"></script>`)).toEqual(["script src=a.js"]);
  });

  it("a script holds its text to its end tag, which `<!-- <script>` hides", () => {
    const body = (html: string) => tagsOf(html).map((tag) => tag.body);
    expect(body(`<script>var a = "</scripts>" + '<\\/script>';</SCRIPT ><script>two</script>`)).toEqual([
      `var a = "</scripts>" + '<\\/script>';`,
      "two",
    ]);
    expect(body(`<script>var s = "<!--";</script><script src="a.js"></script><!-- x -->`)).toEqual([
      `var s = "<!--";`,
      "",
    ]);
    expect(body(`<script><!-- <script> </script> --> still</script><script>next</script>`)).toEqual([
      "<!-- <script> </script> --> still",
      "next",
    ]);
    expect(body(`<script><!--> </script><script>next</script>`)).toEqual(["<!--> ", "next"]);
    // A second `<!--` in there opens nothing more.
    expect(body(`<script><!-- <script> <!-- </script> --> still</script><script>next</script>`)).toEqual([
      "<!-- <script> <!-- </script> --> still",
      "next",
    ]);
    // A script that is never closed is not run: its text is marked.
    expect(tagsOf(`<script>never ended`)).toMatchObject([{ body: "never ended", open: true }]);
    expect(tagsOf(`<script>ended</script>`)[0]?.open).toBeUndefined();
  });

  it("a quote takes everything to the next quote of its kind, and the rest of the page when there is none", () => {
    // The value of `title` is `open><script src=`: the browser sees no second script here.
    expect(seen(`<script src="a.js"></script><a title="open><script src="b.js"></script>`)).toEqual([
      "script src=a.js",
    ]);
    expect(seen(`<script src="a.js"></script><a title='open><script src="b.js"></script>`)).toEqual([
      "script src=a.js",
    ]);
    expect(seen(`<a title='open><script src="b.js"></script>'><script src="c.js"></script>`)).toEqual([
      "script src=c.js",
    ]);
    expect(seen(`<script src="a.js`)).toEqual([]);
  });
});

it("references are decoded as far as an address or a hash is written with them", () => {
  expect(decodeReferences("sha384-a&#43;b&#x2F;c&#x2f;d&plus;e&sol;f&equals;&#61;")).toBe("sha384-a+b/c/d+e/f==");
  expect(decodeReferences("&#0;&#xD800;&#x110000;&bogus;&")).toBe("&#0;&#xD800;&#x110000;&bogus;&");
});

// The second independent review (2026-12-23).
describe("a picture, a formula and a template", () => {
  const apart = (html: string) => tagsOf(html).map((tag) => `${tag.name}${tag.apart ? " apart" : ""}`);

  it("hold no text that hides tags: title, style and textarea are ordinary there, and a tag may close itself", () => {
    expect(seen(`<svg><title/></svg><script src="a.js"></script>`)).toEqual(["script src=a.js"]);
    expect(seen(`<svg><style/><textarea/><xmp/></svg><script src="a.js"></script>`)).toEqual(["script src=a.js"]);
    expect(seen(`<math><title/><noscript/></math><script src="a.js"></script>`)).toEqual(["script src=a.js"]);
    // In HTML a title is text to its end, and a `/` closes nothing.
    expect(seen(`<title/><script src="a.js"></script></title><script src="b.js"></script>`)).toEqual([
      "script src=b.js",
    ]);
    expect(seen(`<svg/><title><script src="a.js"></script></title><script src="b.js"></script>`)).toEqual([
      "script src=b.js",
    ]);
  });

  it("mark what stands in them", () => {
    expect(apart(`<svg><script href="a.js"></script></svg><script src="b.js"></script>`)).toEqual([
      "script apart",
      "script",
    ]);
    expect(apart(`<svg><script href="a.js"/><script href="b.js"/></svg><link href="c.css">`)).toEqual([
      "script apart",
      "script apart",
      "link",
    ]);
    expect(apart(`<template><script src="a.js"></script><link href="b.css"></template><base href="/x/">`)).toEqual([
      "script apart",
      "link apart",
      "base",
    ]);
    expect(apart(`<svg><svg></svg><script href="a.js"/></svg><script src="b.js"></script>`)).toEqual([
      "script apart",
      "script",
    ]);
    // A tag of HTML ends the picture.
    expect(apart(`<svg><g><p><script src="a.js"></script>`)).toEqual(["script"]);
    expect(apart(`<svg><font color="red"><script src="a.js"></script>`)).toEqual(["script"]);
    expect(apart(`<svg><font><script href="a.js"></script>`)).toEqual(["script apart"]);
    // So do two end tags (the third review): `</p>` and `</br>`. No other end tag does.
    expect(apart(`<svg></p><script src="a.js"></script>`)).toEqual(["script"]);
    expect(apart(`<svg><g></br ><script src="a.js"></script>`)).toEqual(["script"]);
    expect(apart(`<svg></div></pre><script href="a.js"></script>`)).toEqual(["script apart"]);
    // All the pictures that are open: what follows is HTML again, where a title holds text.
    expect(apart(`<svg><svg></p><title><script src="a.js"></script></title><script src="b.js"></script>`)).toEqual([
      "script",
    ]);
  });

  it("text between <![CDATA[ and ]]> is text in a picture, and a comment to the next > anywhere else", () => {
    expect(seen(`<svg><text><![CDATA[ <script src="a.js"> <!-- ]]></text></svg><script src="b.js"></script>`)).toEqual([
      "script src=b.js",
    ]);
    expect(seen(`<![CDATA[ > <script src="a.js"></script> ]]><script src="b.js"></script>`)).toEqual([
      "script src=a.js",
      "script src=b.js",
    ]);
    expect(seen(`<![CDATA[ <script src="a.js"></script> ]]><script src="b.js"></script>`)).toEqual(["script src=b.js"]);
  });
});

describe("what a browser takes for a comment", () => {
  it("holds no tag: <!-- -->, <! >, <? > and </ >, each to where a browser ends it", () => {
    const hidden = `<script src="a.js"></script>`;
    expect(seen(`<!-- ${hidden} --><script src="b.js"></script>`)).toEqual(["script src=b.js"]);
    // To the next `>`, which is the one of the tag inside.
    expect(seen(`<! <script src="a.js"><script src="b.js"></script>`)).toEqual(["script src=b.js"]);
    expect(seen(`<? <script src="a.js"><script src="b.js"></script>`)).toEqual(["script src=b.js"]);
    expect(seen(`</ <script src="a.js"><script src="b.js"></script>`)).toEqual(["script src=b.js"]);
    expect(seen(`</><script src="b.js"></script>`)).toEqual(["script src=b.js"]);
  });

  // The fourth review: `<!-->` and `<!--->` end the part of a script that an earlier `<!--` opened.
  it("in the text of a script, `<!-->` leaves what `<!--` opened", () => {
    const after = `<textarea></script><!--</textarea><script src="b.js"></script>`;
    expect(seen(`<script>var a = 1; <!-- <!--> <script> </script>${after}`)).toEqual(["script ", "script src=b.js"]);
    expect(seen(`<script>var a = 1; <!-- <!---> <script> </script>${after}`)).toEqual(["script ", "script src=b.js"]);
    expect(seen(`<script><!-- <script> <!--> </script>${after}`)).toEqual(["script ", "script src=b.js"]);
    // Without it, `<script>` after `<!--` hides the first end tag, as before.
    expect(seen(`<script><!-- <script> </script><script src="a.js"></script> --></script>`)).toEqual(["script "]);
  });
});

describe("a name or a number for a character", () => {
  it("is the character, also with zeros in front and for the marks that an address is written with", () => {
    expect(decodeReferences("a&#00000046;js &#x00002F; &#0; &#x110000;")).toBe("a.js / &#0; &#x110000;");
    expect(decodeReferences("&num;&quest;&Tab;&NewLine;&excl;&lowbar;&percnt;&commat;&bsol;&AMP;")).toBe(
      "#?\t\n!_%@\\&",
    );
    expect(decodeReferences("&tab;&unknown;&Amp;")).toBe("&tab;&unknown;&Amp;");
  });
});
