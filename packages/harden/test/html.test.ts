// Slice 47: a page is read as a browser's tokenizer reads it, as far as Harden needs it.
import { describe, expect, it } from "vitest";
import { decodeReferences, tagsOf, withoutComments } from "../src/html.ts";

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
    expect(body(`<script>never ended`)).toEqual(["never ended"]);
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

it("a page without its comments keeps what is not one", () => {
  expect(withoutComments(`a<!-- b -->c<script>var s = "<!-- kept -->";</script><!--d-->e`)).toBe(
    `ac<script>var s = "<!-- kept -->";</script>e`,
  );
  expect(withoutComments(`a<!-- never ended`)).toBe("a");
  expect(withoutComments(`<textarea><!-- kept --></textarea>`)).toBe(`<textarea><!-- kept --></textarea>`);
});

it("references are decoded as far as an address or a hash is written with them", () => {
  expect(decodeReferences("sha384-a&#43;b&#x2F;c&#x2f;d&plus;e&sol;f&equals;&#61;")).toBe("sha384-a+b/c/d+e/f==");
  expect(decodeReferences("&#0;&#xD800;&#x110000;&bogus;&")).toBe("&#0;&#xD800;&#x110000;&bogus;&");
});
