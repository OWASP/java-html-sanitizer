// SPDX-License-Identifier: Apache-2.0 OR BSD-2-Clause

package org.owasp.html;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTimeoutPreemptively;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.StringReader;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Random;

import nu.validator.htmlparser.dom.HtmlDocumentBuilder;
import org.junit.jupiter.api.Test;
import org.w3c.dom.Document;
import org.w3c.dom.Element;
import org.w3c.dom.Node;
import org.xml.sax.InputSource;

/**
 * The output must stay inside the element that a page puts it in.  A browser
 * closes some elements by itself when it reads a start tag.  If the output has
 * their end tags after that, those can close elements of the page.
 */
class ContainmentTest {
  private static final String[] NAMES = {
      "a", "address", "article", "b", "blockquote", "br", "button", "center",
      "dd", "div", "dl", "dt", "foreignObject", "form", "g", "h1", "h2", "i",
      "li", "math", "mi", "ol", "p", "rp", "rt", "ruby", "section", "span",
      "svg", "table", "td", "tr", "ul", "x-y",
  };

  private static final PolicyFactory ALL = new HtmlPolicyBuilder()
      .allowElements(NAMES).allowWithoutAttributes(NAMES).toFactory();

  @Test
  void testStartTagEndsAnOpenItemOrButton() throws Exception {
    String[][] cases = {
        {
          "<dt><div><dt>a</dt></div>b</dt>c",
          "<dt><div></div></dt><dt>a</dt>bc",
        },
        {
          "<dl><dt>a<div><dd>b</dd></div></dt></dl>",
          "<dl><dt>a<div></div></dt><dd>b</dd></dl>",
        },
        {
          "<button><div><button>a</button></div>b</button>",
          "<button><div></div></button><button>a</button>b",
        },
        // Formatting goes on in the next item, as in a browser.
        {
          "<dt><b><div>a<dd>b",
          "<dt><b><div>a</div></b></dt><dd><b>b</b></dd>",
        },
        // Lists and sections in an item keep their own items.
        {
          "<dl><dd>a<dl><dt>b</dt></dl>c</dd></dl>",
          "<dl><dd>a<dl><dt>b</dt></dl>c</dd></dl>",
        },
        {
          "<dd><section><dd>a</dd></section>b</dd>",
          "<dd><section><dd>a</dd></section>b</dd>",
        },
        {
          "<button><table><tr><td><button>a</button></td></tr></table></button>",
          "<button><table><tbody><tr><td><button>a</button></td></tr></tbody>"
          + "</table></button>",
        },
        {
          "<button><svg><foreignObject><button>a</button></foreignObject></svg>"
          + "</button>",
          "<button><svg><foreignObject><button>a</button></foreignObject></svg>"
          + "</button>",
        },
        // These go on in the ruby and the heading that stay open.
        {
          "<dd><section><div><ruby><dd><rt>a</rt></dd></ruby></div></section>b",
          "<dd><section><div><ruby><dd></dd><rt>a</rt></ruby></div></section>b"
          + "</dd>",
        },
        { "<h1>a<h2>b</h2>c</h1>", "<h1>a</h1><h2>b</h2>c" },
    };
    PolicyFactory p = ALL.and(
        new HtmlPolicyBuilder().allowElements("tbody").toFactory());
    for (String[] c : cases) {
      assertEquals(c[1], p.sanitize(c[0]), c[0]);
      assertEquals("", problemOf(c[1]), c[0]);
    }
  }

  @Test
  void testStartTagEndsForeignElementsNamedLikeHtmlOnes() throws Exception {
    String[][] cases = {
        {
          "<section><div><svg><section><i>a</i></section></svg></div></section>",
          "<section><div><svg><section></section><i>a</i></svg></div>"
          + "</section>",
        },
        {
          "<button><div><math><button><p>a</p></button></math></div></button>",
          "<button><div><math><button></button><p>a</p></math></div></button>",
        },
        // Elements that a browser keeps in the svg stay there.
        {
          "<svg><g><section>a</section></g></svg>",
          "<svg><g><section>a</section></g></svg>",
        },
    };
    for (String[] c : cases) {
      assertEquals(c[1], ALL.sanitize(c[0]), c[0]);
      assertEquals("", problemOf(c[1]), c[0]);
    }
  }

  @Test
  void testRenamedElementsAreJudgedByTheOutput() throws Exception {
    PolicyFactory p = new HtmlPolicyBuilder()
        .allowElements((name, attrs) -> "div", "center")
        .allowElements((name, attrs) -> "dt", "p")
        .allowElements((name, attrs) -> "li", "i")
        .allowElements((name, attrs) -> "dd", "g")
        .allowElements("li", "ul", "dt", "body")
        .toFactory();
    String[][] cases = {
        {
          "<ul><li><center><i>a</i></center>b</li></ul>",
          "<ul><li><div></div></li><li>a</li>b</ul>",
        },
        {
          "<dt><center><p>a</p></center></dt>",
          "<dt><div></div></dt><dt>a</dt>",
        },
        // The balancer does not know g, so it keeps the body.
        {
          "<g><body><center><dt>a</dt></center></body></g>",
          "<dd><body><div></div></body></dd><dt>a</dt>",
        },
    };
    for (String[] c : cases) {
      assertEquals(c[1], p.sanitize(c[0]), c[0]);
      assertEquals("", problemOf(c[1]), c[0]);
    }
  }

  @Test
  void testTextRuleOfTheElementAroundAnSvgThatEndedEarly() {
    PolicyFactory p = new HtmlPolicyBuilder()
        .allowElements("br", "div", "g", "math", "p", "span", "svg")
        .allowWithoutAttributes("span")
        .disallowTextIn("span")
        .toFactory();
    String[][] cases = {
        {
          "<span><svg><p></p>x</svg></span>",
          "<span><svg><p></p></svg></span>",
        },
        {
          "<span><math><br>x</math></span>",
          "<span><math><br /></math></span>",
        },
        {
          "<span><svg><g><p>a</p></g>x</svg></span>",
          "<span><svg><g></g><p>a</p></svg></span>",
        },
        // Text that a browser keeps in the svg stays, as does other text.
        { "<span><svg>x</svg></span>", "<span><svg>x</svg></span>" },
        {
          "<div><svg><p></p>x</svg></div>",
          "<div><svg><p></p>x</svg></div>",
        },
    };
    for (String[] c : cases) {
      assertEquals(c[1], p.sanitize(c[0]), c[0]);
    }
  }

  @Test
  void testRandomOutputStaysInItsContainer() throws Exception {
    Random random = new Random(20261228L);
    for (int i = 0; i < 20000; ++i) {
      String html = randomHtml(random);
      String output = ALL.sanitize(html);
      assertEquals("", problemOf(output), html + " => " + output);
    }
  }

  private static String randomHtml(Random random) {
    StringBuilder html = new StringBuilder();
    for (int n = 3 + random.nextInt(12); --n >= 0;) {
      String name = NAMES[random.nextInt(NAMES.length)];
      int kind = random.nextInt(10);
      if (kind == 0) {
        html.append("text");
      } else {
        html.append(kind < 7 ? "<" : "</").append(name).append('>');
      }
    }
    return html.toString();
  }

  /**
   * Shapes in which an end tag of the output, or a part of a table, would
   * reach the table that a page puts the output in.
   */
  @Test
  void testOutputDoesNotEndTheCellAroundIt() throws Exception {
    String[][] cases = {
        // A table part in HTML content of an svg or math.
        {
          "svg foreignObject table col",
          "<svg><foreignObject><noscript><col>",
          "<svg><foreignObject></foreignObject></svg>",
        },
        {
          "math mtext table col", "<noembed><math><mtext><col>",
          "<math><mtext></mtext></math>",
        },
        // One of the svg itself stays.
        {
          "svg table tr", "<svg><tr>x</tr></svg>", "<svg><tr>x</tr></svg>",
        },
        // A table in what a browser puts in front of another table.
        {
          "table colgroup select option tbody tr td",
          "<colgroup><template><option><tr>",
          "<table><colgroup><select><option></option></select></colgroup>"
          + "</table><table><tbody><tr></tr></tbody></table>",
        },
        {
          "math blockquote option table select tr",
          "<math><blockquote><option><caption><table><select><tr>",
          "<math><blockquote><select><option><table></table><table></table>"
          + "</option></select><table></table><table><tr></tr></table>"
          + "</blockquote></math>",
        },
        // An rtc makes the sanitizer lose track of the svg around it.
        {
          "svg tr foreignObject rtc dl table",
          "<svg><tr><foreignObject><rtc></foreignObject><dl>",
          "<svg><tr><foreignObject><rtc></rtc></foreignObject></tr><dl></dl>"
          + "</svg>",
        },
        // The end tag of the inner root would close the outer one.
        {
          "math tr mtext center table", "<math><tr><mtext><math><center>",
          "<math><tr><mtext><math></math><center></center></mtext></tr></math>",
        },
        {
          "svg tbody foreignObject span table",
          "<svg><tbody><foreignObject><svg><span>",
          "<svg><tbody><foreignObject><svg></svg><span></span>"
          + "</foreignObject></tbody></svg>",
        },
    };
    for (String[] c : cases) {
      String[] names = c[0].split(" ");
      PolicyFactory p = new HtmlPolicyBuilder()
          .allowElements(names).allowWithoutAttributes(names).toFactory();
      String out = p.sanitize(c[1]);
      assertEquals(c[2], out, c[1]);
      assertEquals("", problemInACell(out), out);
    }
    PolicyFactory renaming = new HtmlPolicyBuilder()
        .allowElements((elementName, attrs) -> "table", "center")
        .allowElements("table", "col", "colgroup", "select", "option", "thead")
        .toFactory();
    String out = renaming.sanitize("<center><col><option><thead>");
    assertEquals("", problemInACell(out), out);
  }

  /** Whatever the policy allows, but parts of tables only with tables. */
  @Test
  void testRandomPoliciesKeepTheOutputInItsContainer() throws Exception {
    // The parser of the test does not know templates, and has an older rule
    // for table parts in a select.
    String[] names = {
        "a", "annotation-xml", "article", "b", "blockquote", "button",
        "caption", "center", "col", "colgroup", "dd", "desc", "div", "dl",
        "dt", "fieldset", "font", "foreignObject", "form", "g", "h1", "h2",
        "iframe", "label", "math", "mi", "mtext", "noscript", "object", "ol",
        "p", "rb", "rp", "rt", "rtc", "ruby", "section", "span", "style",
        "svg", "table", "tbody", "td", "th", "title", "tr", "ul", "video",
        "x-y",
    };
    Random random = new Random(20261230L);
    for (int i = 0; i < 4000; ++i) {
      List<String> allowed = new ArrayList<>();
      allowed.add("table");
      for (int n = 3 + random.nextInt(8); --n >= 0;) {
        allowed.add(names[random.nextInt(names.length)]);
      }
      String[] elements = allowed.toArray(new String[0]);
      PolicyFactory p = new HtmlPolicyBuilder()
          .allowElements(elements).allowWithoutAttributes(elements).toFactory();
      for (int j = 0; j < 8; ++j) {
        StringBuilder html = new StringBuilder();
        for (int n = 3 + random.nextInt(10); --n >= 0;) {
          String name = random.nextInt(4) == 0
              ? names[random.nextInt(names.length)]
              : elements[random.nextInt(elements.length)];
          html.append(random.nextInt(4) == 0 ? "</" : "<")
              .append(name).append('>');
        }
        String output = p.sanitize(html.toString());
        String message = allowed + " " + html + " => " + output;
        assertEquals("", problemOf(output), message);
        assertEquals("", problemInACell(output), message);
      }
    }
  }

  private static String problemInACell(String output) throws Exception {
    return problemOf(
        "<!doctype html><body><table><tbody><tr><td id=container>"
        + output + "<br id=after></td></tr></tbody></table>", "container");
  }

  /** A p that a browser closed already does not hide the heading around it. */
  @Test
  void testHeadingInAHeadingAfterAClosedParagraph() throws Exception {
    PolicyFactory p = new HtmlPolicyBuilder()
        .allowElements("div", "h1", "h2", "p").toFactory();
    String out = p.sanitize(
        "<h1>a<div><p><span><h2>b</h2><h1>c<address><h1>d</h1></address></h1>"
        + "</span></p></div></h1>");
    assertEquals(
        "<h1>a<div><p><h2>b</h2><h1>c</h1><h1>d</h1></p></div></h1>", out);
    assertEquals("", problemOf(out));

    String[] names = {"address", "div", "h1", "h2", "p", "span"};
    Random random = new Random(20261229L);
    for (int i = 0; i < 20000; ++i) {
      StringBuilder html = new StringBuilder();
      for (int n = 6 + random.nextInt(14); --n >= 0;) {
        html.append(random.nextInt(3) == 0 ? "</" : "<")
            .append(names[random.nextInt(names.length)]).append('>');
      }
      String output = p.sanitize(html.toString());
      assertEquals("", problemOf(output), html + " => " + output);
    }
  }

  /** An item is not written after the output has closed its list. */
  @Test
  void testItemOfAListThatTheOutputHasClosed() {
    String[] names = {"button", "li", "ol", "span", "svg"};
    PolicyFactory p = new HtmlPolicyBuilder()
        .allowElements(names).allowWithoutAttributes(names).toFactory();
    assertEquals(
        "<button><ol><svg><li><ol><li></li></ol></li></svg></ol></button>"
        + "<button>b</button><span>x</span>",
        p.sanitize(
            "<button><ol><svg><ol><button>b</button></ol></svg>"
            + "<span>x</span>"));
    // Without a list in the policy, an item stays on its own.
    assertEquals(
        "<li>x</li>",
        new HtmlPolicyBuilder().allowElements("li").toFactory()
            .sanitize("<ul><li>x</li></ul>"));
  }

  /** Empty if what follows the output in a page is still in its container. */
  private static String problemOf(String output) throws Exception {
    return problemOf(
        "<!doctype html><body><section><h3><div id=container>"
        + output + "<br id=after></div></h3></section>", "container");
  }

  private static String problemOf(String page, String container)
      throws Exception {
    Document document = new HtmlDocumentBuilder().parse(
        new InputSource(new StringReader(page)));
    Node after = findById(document, "after");
    for (Node n = after; n != null; n = n.getParentNode()) {
      if (n instanceof Element
          && container.equals(((Element) n).getAttribute("id"))) {
        return "";
      }
    }
    return "escapes";
  }

  private static Node findById(Node node, String id) {
    if (node instanceof Element
        && id.equals(((Element) node).getAttribute("id"))) {
      return node;
    }
    for (Node child = node.getFirstChild(); child != null;
         child = child.getNextSibling()) {
      Node found = findById(child, id);
      if (found != null) { return found; }
    }
    return null;
  }

  /**
   * A part of a table that comes out with no table around it ends the cell
   * that a page puts the output in.
   */
  @Test
  void testTablePartNeedsATableInTheOutput() {
    String rest = "<table><tr><td>x</td></tr></table>";
    for (String dropped : new String[] {
             "noscript", "noembed", "noframes", "template" }) {
      for (String part : new String[] {
               "caption", "col", "colgroup", "tbody", "td", "tfoot", "th",
               "thead", "tr" }) {
        String in = "<" + dropped + "><" + part + "></" + dropped + ">" + rest;
        String out = Sanitizers.TABLES.sanitize(in);
        assertTrue(
            out.startsWith("<table>") && out.endsWith("</table>"),
            in + " => " + out);
      }
    }
    PolicyFactory p = Sanitizers.TABLES.and(Sanitizers.FORMATTING);
    assertEquals("<u>t</u>", p.sanitize("<u><template><caption>t"));
    PolicyFactory custom = new HtmlPolicyBuilder()
        .allowElements((name, attrs) -> name, "table")
        .allowElements("tbody", "tr", "td").toFactory();
    assertEquals("", custom.sanitize("<noscript><video><td>"));
    // The table is closed in front of the fieldset.
    PolicyFactory fieldsets = new HtmlPolicyBuilder()
        .allowElements("table", "tbody", "tr", "td", "fieldset").toFactory();
    for (String root : new String[] { "svg", "math" }) {
      assertEquals(
          "<table></table><fieldset></fieldset>",
          fieldsets.sanitize("<" + root + "><caption><fieldset><tbody>"));
    }
    // Nor does a cell of the output hold one.
    for (String cell : new String[] { "td", "th", "caption" }) {
      String in = "<table><" + cell + "><noscript><col></noscript>x";
      String out = Sanitizers.TABLES.sanitize(in);
      assertFalse(out.contains("<col"), in + " => " + out);
      assertTrue(out.contains("x"), in + " => " + out);
    }
    // The table before the dropped element does not hold what follows it.
    assertEquals(
        "<table><colgroup><col /></colgroup></table>",
        Sanitizers.TABLES.sanitize("<col><noscript><col>"));
    // A template that is kept holds the part, and so does an svg, and a
    // policy without tables decides about the parts itself.
    assertEquals(
        "<template><col /></template>",
        new HtmlPolicyBuilder().allowElements("template", "table", "col")
            .toFactory().sanitize("<template><col></template>"));
    assertEquals(
        "<svg><td>x</td></svg>",
        new HtmlPolicyBuilder().allowElements("svg", "table", "tr", "td")
            .toFactory().sanitize("<svg><td>x</td></svg>"));
    assertEquals(
        "<td>x</td>",
        new HtmlPolicyBuilder().allowElements("td")
            .toFactory().sanitize("<template><td>x</td></template>"));
  }

  /** The list that a list item implies does not go into a table either. */
  @Test
  void testImpliedListIsNotPutInATable() {
    PolicyFactory p = Sanitizers.TABLES.and(Sanitizers.BLOCKS);
    String list = "<ul><li>x</li></ul>";
    String[][] cases = {
        { "<table><template><li>x", "<table></table>" + list },
        { "<table><colgroup><li>x",
          "<table><colgroup></colgroup></table>" + list },
        { "<colgroup><li>x", "<table><colgroup></colgroup></table>" + list },
        { "<table><tr><template><li>x",
          "<table><tbody><tr></tr></tbody></table>" + list },
        { "<table><tr><td><li>x",
          "<table><tbody><tr><td>" + list + "</td></tr></tbody></table>" },
    };
    for (String[] c : cases) {
      String out = p.sanitize(c[0]);
      assertEquals(c[1], out, c[0]);
      assertEquals(out, p.sanitize(out), c[0]);
    }
  }

  /** Nor does the table that a cell in a dropped element implies. */
  @Test
  void testImpliedTableIsNotPutDirectlyInATable() {
    PolicyFactory p = new HtmlPolicyBuilder()
        .allowElements("table", "tr", "td").toFactory();
    String rest = "<table><tr><td>z</td></tr></table>w";
    String[][] cases = {
        { "<caption><noscript><caption></noscript>y</caption><tr><td>z</table>w",
          "<table></table><table></table>y" + rest },
        { "<th><h3><noscript><th></noscript>y</h3>k<td>z</table>w",
          "<table><tr></tr></table><table><tr></tr></table>yk" + rest },
    };
    for (String[] c : cases) {
      String out = p.sanitize(c[0]);
      assertEquals(c[1], out, c[0]);
      assertEquals(out, p.sanitize(out), c[0]);
    }
  }

  /** A caller can send events without a limit on nesting. */
  @Test
  void testStartTagsDeepInTheOutputTakeLinearTime() {
    PolicyFactory p = new HtmlPolicyBuilder()
        .allowElements("span", "button", "li", "dd", "rt", "h1")
        .allowWithoutAttributes("span").toFactory();
    int n = 100000;
    for (String child : new String[] { "button", "li", "dd", "rt", "h1" }) {
      assertTimeoutPreemptively(Duration.ofSeconds(20), () -> {
        HtmlSanitizer.Policy events = p.apply(
            HtmlStreamRenderer.create(
                new StringBuilder(), Handler.DO_NOTHING));
        events.openDocument();
        for (int i = 0; i < n; ++i) {
          events.openTag("span", new ArrayList<>());
        }
        for (int i = 0; i < n; ++i) {
          events.openTag(child, new ArrayList<>());
          events.closeTag(child);
        }
        events.closeDocument();
      }, child);
    }
  }

  /** Nor does closing many of them with many dropped elements above. */
  @Test
  void testManyOutputElementsBelowDroppedOnesTakeLinearTime() {
    PolicyFactory p = new HtmlPolicyBuilder()
        .allowElements(
            "a", "nobr", "p", "div", "span", "h1", "dd", "td", "g", "desc")
        .allowWithoutAttributes("a", "nobr", "span").toFactory();
    int n = 20000;
    String[][] cases = {
        // What is below the dropped elements, and what is above.
        { "a", "div", "span", "a", "/a" },
        { "nobr", "div", "span", "nobr", "/nobr" },
        { "p", "g", "p", "/p", "desc", "td", "/td" },
        { "h1", "dd", "dd", "/dd", "h1", "/h1" },
    };
    for (String[] c : cases) {
      assertTimeoutPreemptively(Duration.ofSeconds(20), () -> {
        HtmlSanitizer.Policy events = p.apply(
            HtmlStreamRenderer.create(
                new StringBuilder(), Handler.DO_NOTHING));
        events.openDocument();
        for (int i = 0; i < 2 * n; ++i) {
          events.openTag(c[i % 2], new ArrayList<>());
        }
        for (int i = 0; i < 2 * n; ++i) {
          events.openTag("dropped", new ArrayList<>());
        }
        for (int i = 0; i < n; ++i) {
          for (int k = 2; k < c.length; ++k) {
            if (c[k].startsWith("/")) {
              events.closeTag(c[k].substring(1));
            } else {
              events.openTag(c[k], new ArrayList<>());
            }
          }
        }
        events.closeDocument();
      }, String.join(" ", c));
    }
  }

  /** The rules that close them hold as deep as the balancer lets HTML nest. */
  @Test
  void testLinkInALinkAtTheNestingLimit() {
    PolicyFactory p = new HtmlPolicyBuilder()
        .allowElements("nobr", "div", "span")
        .allowWithoutAttributes("nobr", "span").toFactory();
    for (int depth : new int[] { 1, 200, 252 }) {
      StringBuilder in = new StringBuilder();
      StringBuilder want = new StringBuilder();
      for (int i = 0; i < depth; ++i) {
        in.append("<div>");
        want.append("<div>");
      }
      in.append("<nobr><span><nobr>x");
      want.append("<nobr><span>x</span></nobr>");
      for (int i = 0; i < depth; ++i) { want.append("</div>"); }
      assertEquals(want.toString(), p.sanitize(in.toString()));
    }
  }

  /** Text of a dropped video stays out, whatever is around it. */
  @Test
  void testDroppedTablePartDoesNotShowHiddenText() {
    for (String in : new String[] {
             "<noscript><video><tr><td>hidden</td></tr></video></noscript>5",
             "<noscript><video><td>hidden</td></video></noscript>5",
             "<noscript><video><caption>hidden</caption></video></noscript>5",
         }) {
      assertEquals("5", Sanitizers.TABLES.sanitize(in), in);
    }
  }

  /** An element policy that keeps the name makes no difference. */
  @Test
  void testTablePartOfACustomPolicyNeedsATableToo() {
    ElementPolicy keep = (name, attrs) -> name;
    ElementPolicy toDiv = (name, attrs) -> "div";
    String in = "<noscript><video><td>";
    assertEquals("", new HtmlPolicyBuilder()
        .allowElements(keep, "table", "tr", "td").toFactory().sanitize(in));
    // This one is no part of a table in the output.
    assertEquals("<div></div>", new HtmlPolicyBuilder()
        .allowElements("table", "tr").allowElements(toDiv, "td")
        .toFactory().sanitize(in));
  }

  /** The item that a dropped list implies does not go into a table either. */
  /** On its own an item ends the list item of the page that holds it. */
  @Test
  void testItemsOfADroppedListGetAList() {
    PolicyFactory blocks = Sanitizers.BLOCKS.and(Sanitizers.FORMATTING);
    PolicyFactory noOl = new HtmlPolicyBuilder()
        .allowElements("ul", "li", "b", "p").toFactory();
    String[][] cases = {
        { "<dir><li>a<li>b</li><li>c</dir>d",
          "<ul><li>a</li><li>b</li><li>c</li></ul>d" },
        { "<dir>a<li>b</dir>c", "a<ul><li>b</li></ul>c" },
        { "<dir><b><li>a</b><li>b</dir>c",
          "<b><ul><li>a</li></ul></b><ul><li>b</li></ul>c" },
        { "<ul><li>a<dir><li>b</dir></ul>c",
          "<ul><li>a</li><li>b</li></ul>c" },
    };
    for (String[] c : cases) {
      assertEquals(c[1], blocks.sanitize(c[0]), c[0]);
      assertEquals(c[1], noOl.sanitize(c[0]), c[0]);
      assertEquals(c[1], blocks.sanitize(c[1]), c[1]);
    }
    assertEquals(
        "<ul><li>a</li><li>b</li></ul>c",
        noOl.sanitize("<ol><li>a</li><li>b</li></ol>c"));
    assertEquals(
        "<p>a</p><ul><li>b</li></ul>c",
        noOl.sanitize("<ol><p>a<li>b</ol>c"));
    assertEquals(
        "<ol><li>a</li></ol>b", blocks.sanitize("<ol><li>a</ol>b"));
    // Without ul there is no list to give the items.
    assertEquals(
        "<li>a</li>b",
        new HtmlPolicyBuilder().allowElements("li").toFactory()
            .sanitize("<ol><li>a</ol>b"));
  }

  @Test
  void testItemsOfADroppedListGetAListFromCustomPolicies() {
    ElementPolicy same = (elementName, attrs) -> elementName;
    ElementPolicy addsClass = (elementName, attrs) -> {
      attrs.add("class");
      attrs.add("c");
      return elementName;
    };
    PolicyFactory item = new HtmlPolicyBuilder()
        .allowElements("ul").allowElements(addsClass, "li").toFactory();
    PolicyFactory list = new HtmlPolicyBuilder()
        .allowElements(same, "ul").allowElements("li").toFactory();
    for (String in : new String[] {"<ol><li>x</ol>", "<dir><li>x</dir>"}) {
      assertEquals("<ul><li class=\"c\">x</li></ul>", item.sanitize(in), in);
      assertEquals("<ul><li>x</li></ul>", list.sanitize(in), in);
    }
  }

  /** A form or a part of a table can leave an item behind without its list. */
  @Test
  void testNoItemIsLeftWithoutItsList() {
    PolicyFactory p = new HtmlPolicyBuilder()
        .allowElements("table", "form", "ul", "li").toFactory();
    String[][] cases = {
        { "<caption><noscript><ul><b><colgroup>x</b><li>",
          "<table></table><ul><li>x</li><li></li></ul>" },
        { "<form><noscript></form><li><form></li>x",
          "<form><ul><li></li></ul></form><form></form>x" },
    };
    for (String[] c : cases) { assertEquals(c[1], p.sanitize(c[0]), c[0]); }
    // The item ends the renamed list, which is in no HTML.
    PolicyFactory renamed = new HtmlPolicyBuilder()
        .allowElements("math", "ul", "li")
        .allowElements((elementName, attrs) -> "section", "ol").toFactory();
    assertEquals(
        "<math><section>x</section></math>",
        renamed.sanitize("<math><ol><li>x"));
    PolicyFactory renamedToMi = new HtmlPolicyBuilder()
        .allowElements("ul", "li", "p", "noscript")
        .allowElements((elementName, attrs) -> "mi", "ol").toFactory();
    assertEquals(
        "<p><noscript><mi>x</mi></noscript></p>",
        renamedToMi.sanitize("<p><noscript><ol><li>x"));
    // Nothing in the page ends here.
    PolicyFactory dir = new HtmlPolicyBuilder()
        .allowElements("dir", "ul", "li").toFactory();
    assertEquals("<dir><li>x</li></dir>", dir.sanitize("<dir><li>x</dir>"));
  }

  /** The sanitizer stops following what a browser does at some tags. */
  @Test
  void testForeignElementsEndWhereTheContextIsUnknown() throws Exception {
    StringBuilder deep = new StringBuilder();
    for (int i = 0; i < 33; ++i) { deep.append("<table><td>"); }
    for (int i = 0; i < 33; ++i) { deep.append("</td></table>"); }
    PolicyFactory p = new HtmlPolicyBuilder()
        .allowElements(
            "frameset", "table", "td", "section", "div", "svg", "math", "span",
            "g", "desc", "mi", "template", "p", "button")
        .allowWithoutAttributes("span").toFactory();
    for (String before : new String[] {
             "", "<frameset></frameset>", deep.toString(),
             "<template></template>"}) {
      String start = p.sanitize(before);
      String[][] cases = {
          { "<section><div><svg><section><span>x",
            "<section><div><svg><section></section><span>x</span></svg></div>"
            + "</section>" },
          { "<section><div><math><section><span>x",
            "<section><div><math><section></section><span>x</span></math></div>"
            + "</section>" },
          { "<svg><section><desc><svg><p>x",
            "<svg><section><desc><svg></svg><p>x</p></desc></section></svg>" },
          { "<svg><g><button><p>a<p>b",
            "<svg><g><button></button></g><p>a</p><p>b</p></svg>" },
          { "<svg><p><div><section><div>x",
            "<svg><p></p><div><section><div>x</div></section></div></svg>" },
      };
      for (String[] c : cases) {
        assertEquals(start + c[1], p.sanitize(before + c[0]), before + c[0]);
      }
    }
  }

  /** An element can have the name of an integration point, but not be one. */
  @Test
  void testNamesOfIntegrationPointsWhereTheContextIsUnknown() {
    PolicyFactory p = new HtmlPolicyBuilder()
        .allowElements(
            "frameset", "svg", "math", "mtext", "annotation-xml", "section",
            "center", "desc")
        .allowAttributes("encoding").onElements("annotation-xml").toFactory();
    String before = "<frameset></frameset>";
    String[][] cases = {
        { "<svg><mtext><section><center>x",
          "<svg><mtext><section></section></mtext><center>x</center></svg>" },
        { "<math><desc><section><center>x",
          "<math><desc><section></section></desc><center>x</center></math>" },
        { "<math><annotation-xml><section><center>x",
          "<math><annotation-xml><section></section></annotation-xml>"
          + "<center>x</center></math>" },
        { "<math><annotation-xml encoding='text/html'><section><center>x",
          "<math><annotation-xml encoding=\"text/html\"><section><center>x"
          + "</center></section></annotation-xml></math>" },
        { "<math><mtext><section><center>x",
          "<math><mtext><section><center>x</center></section></mtext></math>" },
        { "<math><annotation-xml><svg><desc><section><center>x",
          "<math><annotation-xml><svg><desc><section><center>x</center>"
          + "</section></desc></svg></annotation-xml></math>" },
    };
    for (String[] c : cases) {
      assertEquals(before + c[1], p.sanitize(before + c[0]), c[0]);
    }
  }

  /** Such as after a row that is directly in its table. */
  @Test
  void testHtmlStaysInAnIntegrationPointWhenTheContextGetsUnknown() {
    PolicyFactory p = new HtmlPolicyBuilder()
        .allowElements(
            "svg", "math", "desc", "foreignObject", "mi", "table", "tr",
            "div", "p").toFactory();
    for (String around : new String[] {
             "<svg><desc>", "<svg><foreignObject>", "<math><mi>",
             "<math><mi><svg><desc>"}) {
      String end = p.sanitize(around).substring(around.length());
      for (String more : new String[] {
               "<div>x</div>", "<p>x</p>", "<table></table>",
               "<svg></svg><p>x</p>"}) {
        String row = "<table><tr></tr></table>";
        assertEquals(
            around + row + more + end, p.sanitize(around + row + more));
      }
    }
  }

  /** It ends the paragraph, and with that what is open in it. */
  @Test
  void testRuleInParagraphInSvg() {
    ElementPolicy toRule = (elementName, attrs) -> "hr";
    PolicyFactory p = new HtmlPolicyBuilder()
        .allowElements(
            "svg", "x-page", "foreignObject", "p", "math", "mi", "mtext")
        .allowElements(toRule, "br").toFactory();
    assertEquals(
        "<svg><x-page><foreignObject><p><foreignObject></foreignObject></p>"
        + "<hr /></foreignObject></x-page></svg>",
        p.sanitize("<svg><x-page><foreignObject><p><foreignObject><br>"));
    assertEquals(
        "<math><mi><p><mtext></mtext></p><hr /></mi></math>",
        p.sanitize("<math><mi><p><mtext><br>"));
  }

  /** The select stayed open, so the end tag of the item did nothing. */
  @Test
  void testDroppedSelectEndsWithItsEndTag() {
    PolicyFactory p = new HtmlPolicyBuilder()
        .allowElements("ul", "li", "table", "tr", "td").toFactory();
    for (String options : new String[] {
           "<option>a</option><option>b</option>", "<option>a<option>b",
           "<optgroup><option>a</option><option>b</option></optgroup>",
           "<optgroup>a<option>b", "a<option>b",
         }) {
      String select = "<select>" + options + "</select>";
      assertEquals(
          "<ul><li>ab c</li><li>ab</li><li>d</li></ul>",
          p.sanitize(
              "<ul><li>" + select + " c</li><li>" + select
              + "</li><li>d</li></ul>"),
          options);
      assertEquals(
          "ab<table><tr><td><table></table>ab</td><td>d</td></tr></table>",
          p.sanitize(
              select + "<table><tr><td><table><caption>" + select
              + "</caption></table></td><td>d</td></tr></table>"),
          options);
    }
  }

  /** Its end tag would end the outer root, and with that the section. */
  @Test
  void testInnerRootEndsWithHtmlBetween() throws Exception {
    PolicyFactory p = new HtmlPolicyBuilder()
        .allowElements("math", "section", "mi", "p", "template").toFactory();
    for (String before : new String[] {"", "<template></template>"}) {
      for (String dropped : new String[] {"", "<video>", "<select>"}) {
        String out = p.sanitize(
            before + "<math><section><mi><p><math>" + dropped + "<p>x");
        assertEquals(
            before + "<math><section><mi><p><math></math></p><p>x</p>"
            + "</mi></section></math>",
            out);
        assertEquals("", problemOf(out.substring(before.length())), out);
      }
    }
  }

  /** Though its end tag is still to come. */
  @Test
  void testHtmlHasLeftTheSvgWhenTheContextGetsUnknown() {
    PolicyFactory p = new HtmlPolicyBuilder()
        .allowElements("svg", "table", "tr", "section", "p").toFactory();
    String html = "<svg><p></p><table><tr></tr></table>"
        + "<section>a<p>b</p>c</section></svg>";
    assertEquals(html, p.sanitize(html));
  }

  /** The end tag of the inner one would end the outer one. */
  @Test
  void testBlockInAnHtmlForeignObjectInAParagraph() {
    PolicyFactory p = new HtmlPolicyBuilder()
        .allowElements("foreignObject", "svg", "p", "section").toFactory();
    assertEquals(
        "<svg><foreignObject><p><foreignObject></foreignObject></p>"
        + "<section></section></foreignObject></svg>",
        p.sanitize("<svg><foreignObject><p><foreignObject><section>"));
  }

  /** The start tag of the inner paragraph has ended the outer one. */
  @Test
  void testHeadingInAHeadingWithParagraphsBetween() {
    PolicyFactory p = Sanitizers.BLOCKS.and(Sanitizers.FORMATTING);
    assertEquals(
        "<h1><p><b><p><i></i></p></b></p></h1><h2>x</h2>",
        p.sanitize("<h1><p><b><p><i><h2>x</h2></i></p></b></p></h1>"));
    assertEquals(
        "<h1><p><b><p><i><p></p></i></p></b></p></h1><h2>x</h2>",
        p.sanitize("<h1><p><b><p><i><p><h2>x"));
  }

  /** The end tags of the formatting elements are left over in a browser. */
  @Test
  void testHeadingInAHeadingAfterABlockInAParagraph() throws Exception {
    PolicyFactory p = Sanitizers.BLOCKS.and(Sanitizers.FORMATTING)
        .and(Sanitizers.TABLES);
    String[][] cases = {
        { "<h1><sub><p><sub><div>a</div></sub></p><h2>x",
          "<h1><sub><p><sub></sub></p><div>a</div><h2>x</h2></sub></h1>" },
        { "<h1><sub><p><sub><table></table><h2>x",
          "<h1><sub><p><sub></sub></p><table></table><h2>x</h2></sub></h1>" },
        // Without a heading it stays as it was.
        { "<p><sub><div>a</div></sub></p>",
          "<p><sub><div>a</div></sub></p>" },
    };
    for (String[] c : cases) {
      String out = p.sanitize(c[0]);
      assertEquals(c[1], out);
      assertEquals("", problemOf(out), out);
    }
  }

  @Test
  void testOptionEndsAnotherOne() {
    PolicyFactory p = new HtmlPolicyBuilder()
        .allowElements("option", "optgroup", "span")
        .allowWithoutAttributes("span").toFactory();
    assertEquals(
        "<option><span><option></option><optgroup></optgroup></span></option>",
        p.sanitize("<option><span><option><optgroup>"));
  }

  /** An HTML element can have the name of an integration point. */
  @Test
  void testEndTagsOfElementsNamedLikeIntegrationPoints() {
    PolicyFactory p = new HtmlPolicyBuilder()
        .allowElements("svg", "span", "foreignObject")
        .allowWithoutAttributes("span").toFactory();
    assertEquals(
        "<foreignObject><span><svg><foreignObject><svg></svg><span></span>"
        + "</foreignObject></svg></span></foreignObject>",
        p.sanitize("<foreignObject><span><svg><foreignObject><svg><span>"));
  }

  /** Without scripting, a browser reads HTML in a noscript. */
  @Test
  void testBlockInANoscriptInAParagraph() {
    PolicyFactory p = new HtmlPolicyBuilder()
        .allowElements("noscript", "div", "p", "li", "ul", "dl", "dd")
        .toFactory();
    assertEquals(
        "<ul><li><p><noscript><div><ul><li></li></ul></div></noscript></p>"
        + "</li></ul>",
        p.sanitize("<ul><li><p><noscript><div><li>"));
    assertEquals(
        "<dl><dd><p><noscript><div>a</div></noscript></p></dd>"
        + "<dd>b</dd></dl>",
        p.sanitize("<dl><dd><p><noscript><div>a<dd>b"));
    // With scripting, nobody sees what is in it, and nothing gets out.
    for (String html : new String[] {
           "<p>a<noscript><p>b</p></noscript>c</p>",
           "<p>a<noscript><p>b</p>c</noscript></p><p>d</p>",
           "<p>a<noscript><div>b</div></noscript></p>",
         }) {
      assertEquals(html, p.sanitize(html));
    }
  }

  @Test
  void testBlockInAParagraphInAHeading() {
    PolicyFactory p = new HtmlPolicyBuilder()
        .allowElements("h1", "h2", "p", "b", "a", "div")
        .allowWithoutAttributes("a").toFactory();
    String[][] cases = {
        { "<h1><p><a>a<div>b</div></a></p></h1>", null },
        { "<h1><p><b>a<div>b</div></b></p></h1>", null },
        { "<h1><p>a<h2>b", "<h1><p>a</p></h1><h2>b</h2>" },
        { "<h1><p><b>a<h2>b", "<h1><p><b>a</b></p></h1><h2>b</h2>" },
        { "<h1><p><b>a<div>b</div><h2>c",
          "<h1><p><b>a<div>b</div></b></p></h1><h2>c</h2>" },
        { "<h1><p><b>a<div>b<h2>c</h2></div></b></p></h1>", null },
        // The end tag of the inner one would end the outer one.
        { "<h1><b><p><b>a<div>b</div></b></p><h2>c",
          "<h1><b><p><b>a</b></p><div>b</div><h2>c</h2></b></h1>" },
    };
    for (String[] c : cases) {
      assertEquals(c[1] != null ? c[1] : c[0], p.sanitize(c[0]), c[0]);
    }
  }

  @Test
  void testTemplateInSvgWhereTheContextIsUnknown() {
    PolicyFactory p = new HtmlPolicyBuilder()
        .allowElements("svg", "h1", "h2", "template").toFactory();
    assertEquals(
        "<template></template><h1><svg><template></template></svg></h1>"
        + "<h2></h2>",
        p.sanitize("<template></template><h1><svg><template><h2>"));
    // This one is in no SVG in a browser.
    assertEquals(
        "<template></template><svg><h1></h1><template><h2></h2></template>"
        + "</svg>",
        p.sanitize("<template></template><svg><h1></h1><template><h2>"));
  }

  /** In SVG and MathML, no element is a table or an HTML template. */
  @Test
  void testTablePartInAnElementOfSvgNamedLikeOne() {
    PolicyFactory p = new HtmlPolicyBuilder()
        .allowElements(
            "svg", "foreignObject", "desc", "math", "mi", "table", "tbody",
            "tr", "td")
        .allowAttributes("class").globally()
        .disallowWithoutAttributes("table").toFactory();
    String[][] cases = {
        { "<svg><td><foreignObject><td>x",
          "<svg><td><foreignObject>x</foreignObject></td></svg>" },
        { "<svg><tbody><desc><tbody>",
          "<svg><tbody><desc></desc></tbody></svg>" },
        { "<math><td><mi><td>x", "<math><td><mi>x</mi></td></math>" },
    };
    for (String[] c : cases) { assertEquals(c[1], p.sanitize(c[0]), c[0]); }
  }

  @Test
  void testTablePartAfterATemplateInSvg() {
    PolicyFactory p = new HtmlPolicyBuilder()
        .allowElements(
            "template", "svg", "p", "table", "tr", "td", "caption", "col")
        .toFactory();
    assertEquals(
        "<template></template><p><svg><template></template></svg></p>"
        + "<p></p>x",
        p.sanitize("<template></template><p><svg><template><p><caption>x"));
    assertEquals(
        "<template></template><svg><template><p></p>x</template></svg>",
        p.sanitize("<template></template><svg><template><p></p><col>x"));
    assertEquals(
        "<template></template><template><caption>x</caption></template>",
        p.sanitize("<template></template><template><caption>x"));
  }

  /** The implied table in the marquee is closed only once. */
  @Test
  void testTableAroundATemplateIsNotClosedForAnotherOne() {
    PolicyFactory p = new HtmlPolicyBuilder()
        .allowElements("table", "template", "marquee", "col", "ul", "li")
        .toFactory();
    assertEquals(
        "<table><template><marquee><ul><li></li></ul></marquee><col />"
        + "</template></table>",
        p.sanitize(
            "<table><template><marquee><tr><span><col><li></table><col>"));
  }

  /** The balancer ends the outer one if no svg is between. */
  @Test
  void testLinkInALinkThroughAnSvgThatEnded() {
    PolicyFactory p = new HtmlPolicyBuilder()
        .allowElements("a", "svg", "foreignObject", "object", "span", "b")
        .allowWithoutAttributes("a", "span").toFactory();
    String[][] cases = {
        // The end tag of the span would be left over.
        { "<a>a<svg><object><span>b<a>c",
          "<a>a<svg><object></object><span>b</span></svg></a><a>c</a>" },
        { "<a>a<svg><foreignObject><b>b<a>c</a></b></foreignObject></svg></a>",
          "<a>a<svg><foreignObject><b>b<a>c</a></b></foreignObject></svg></a>"
        },
        { "<a>a<svg><a>b</a></svg>c</a>", "<a>a<svg><a>b</a></svg>c</a>" },
    };
    for (String[] c : cases) { assertEquals(c[1], p.sanitize(c[0]), c[0]); }
  }

  /** Of more than three, a browser does not open the outermost again. */
  @Test
  void testNobrInANobrWithManyFormattingElementsBetween() {
    PolicyFactory p = new HtmlPolicyBuilder()
        .allowElements("nobr", "i", "b", "u", "s", "p").toFactory();
    assertEquals(
        "<nobr><i><b><u><p>x<nobr>y</nobr></p></u></b></i></nobr>",
        p.sanitize("<nobr><i><b><u><p>x<nobr>y"));
    assertEquals(
        "<nobr><i><b><u><s><p>xy</p></s></u></b></i></nobr>",
        p.sanitize("<nobr><i><b><u><s><p>x<nobr>y"));
  }

  /** The list keeps the item around it open, although neither comes out. */
  @Test
  void testDroppedTermInADroppedList() {
    String input = "<dd>a<dl><dt>q</dt></dl>c</dd>";
    assertEquals(
        "<dd>aqc</dd>",
        new HtmlPolicyBuilder().allowElements("dd").toFactory()
            .sanitize(input));
    assertEquals(
        "<dl><dd>a<dl><dt>q</dt></dl>c</dd></dl>",
        new HtmlPolicyBuilder().allowElements("dd", "dl", "dt").toFactory()
            .sanitize("<dl>" + input + "</dl>"));
  }

  /** Formatting that ended after a cell does not pile up around buttons. */
  @Test
  void testManyButtonsWithACellWithoutATable() {
    PolicyFactory p = new HtmlPolicyBuilder()
        .allowElements("button", "b", "li", "table", "tbody", "td", "tr", "ul")
        .toFactory();
    String input = "<button><b><td></td><li>i</li></b></button>x";
    String output = "<button><b><table><tbody><tr><td></td></tr></tbody>"
        + "</table><ul><li>i</li><li>x</li></ul></b></button>";
    assertEquals(output, p.sanitize(input));
    StringBuilder inputs = new StringBuilder();
    StringBuilder outputs = new StringBuilder();
    for (int i = 0; i < 300; ++i) {
      inputs.append(input);
      // Bold goes on around the later buttons, but only once.
      outputs.append(i == 1 ? "<b>" : "").append(output);
    }
    assertEquals(outputs + "</b>", p.sanitize(inputs.toString()));
  }

  @Test
  void testManyItemsWithHiddenText() {
    StringBuilder dropped = new StringBuilder();
    StringBuilder items = new StringBuilder();
    StringBuilder buttons = new StringBuilder();
    for (int i = 0; i < 100_000; ++i) {
      dropped.append("<x-y>");
      items.append("<dt></dt>");
      buttons.append("<button></button>");
    }
    assertTimeoutPreemptively(Duration.ofSeconds(20), () -> {
      new HtmlPolicyBuilder().allowElements("dd", "p").toFactory()
          .sanitize("<dd>" + dropped + "<noscript>" + items);
      new HtmlPolicyBuilder().allowElements("button", "p").toFactory()
          .sanitize("<button>" + dropped + "<object>" + buttons);
    });
  }

  /** Chrome lets the end tag of a {@code span} end a {@code dialog} in it. */
  @Test
  void testBlockInAParagraphInADialog() {
    PolicyFactory p = new HtmlPolicyBuilder()
        .allowElements(
            "dialog", "div", "dt", "li", "p", "search", "section", "ul")
        .allowElements("span").allowWithoutAttributes("span").toFactory();
    for (String name : new String[] {"dialog", "search"}) {
      String start = "<" + name + ">";
      String end = "</" + name + ">";
      assertEquals(
          "<ul><li>" + start + "<dt><span>" + start + "<p><span></span></p>"
              + "<section>x</section>" + end + "</span></dt>" + end
              + "</li></ul>",
          p.sanitize(
              "<ul><li>" + start + "<dt><span>" + start
                  + "<p><span><section>x"));
      // This can end nothing else.
      String ordinary = start + "<p><span><div>x</div></span></p>" + end;
      assertEquals(ordinary, p.sanitize(ordinary));
    }
  }

  /** A link that is directly in a row closes the table in the output. */
  @Test
  void testTablePartAfterALinkInADroppedCell() {
    PolicyFactory p = new HtmlPolicyBuilder()
        .allowElements("a", "caption", "col", "table", "tbody", "td", "tr")
        .allowWithoutAttributes("a").toFactory();
    for (String part : new String[] {
             "<tr>", "<caption></caption>", "<col>", "<tbody>", "<td>"}) {
      String out = p.sanitize("<td><table><math><th><a></x>" + part);
      assertEquals(
          "<table><tbody><tr><td><table></table><table><tbody><tr></tr></tbody>"
              + "</table><a></a></td></tr></tbody></table>",
          out, part);
    }
  }

  /** What an item, cell or image may do depends on what is closed first. */
  @Test
  void testPartAfterManyRootsInOneAnother() throws Exception {
    for (String[] root : new String[][] {
             {"svg", "desc"}, {"svg", "foreignObject"}, {"math", "mi"}}) {
      String svg = "<" + root[0] + ">";
      for (String name : new String[] {
               "caption", "col", "image", "li", "td", "tr"}) {
        PolicyFactory p = new HtmlPolicyBuilder()
            .allowElements(root[0], root[1], "p", "table", "ul", name)
            .toFactory();
        StringBuilder roots = new StringBuilder();
        for (int n = 1; n <= 4; ++n) {
          roots.append(svg).append('<').append(root[1]).append('>');
          for (String before : new String[] {"", svg}) {
            String input = before + roots + svg + "<p></" + root[0] + "><"
                + name + ">";
            String output = p.sanitize(input);
            assertEquals("", problemOf(output), input);
            String ends = "</" + root[0] + "></" + root[1] + "></" + root[0]
                + "><";
            assertFalse(output.contains(ends + "image"), output);
          }
        }
      }
    }
  }

  /** The end tags of one root make a browser end the next one, and so on. */
  @Test
  void testStartTagAfterManyRootsInOneAnother() throws Exception {
    PolicyFactory p = new HtmlPolicyBuilder()
        .allowElements(
            "ul", "li", "div", "p", "h1", "h2", "svg", "desc", "math", "mi")
        .toFactory();
    for (String root : new String[] {"<svg><desc>", "<math><mi>"}) {
      String end = root.equals("<svg><desc>") ? "</svg>" : "</math>";
      StringBuilder roots = new StringBuilder();
      for (int n = 1; n <= 12; ++n) {
        roots.append(root);
        for (String[] item : new String[][] {
                 {"<ul><li>", "<li>x</ul>"}, {"<h1>", "<h2>x</h2>"}}) {
          String input = item[0] + "<div>" + roots
              + (root.startsWith("<svg") ? "<svg>" : "<math>") + "<p></p>"
              + end + item[1];
          assertEquals("", problemOf(p.sanitize(input)), input);
        }
      }
    }
  }

  /** One directly in a cell would end it, and that can be one of the page. */
  @Test
  void testTablePartBelowADroppedElementInADroppedTemplate() {
    String start = "<table><tbody><tr><td>";
    String end = "</td></tr></tbody></table>";
    String[][] cases = {
        { "<video><tfoot>", "" },
        { "<audio><tbody>", "<table><tbody></tbody></table>" },
        { "<video><tr><td>a</td></tr>b", "ab" },
        { "<video><td>a<td>b", "ab" },
        { "<tfoot>", "<table><tfoot></tfoot></table>" },
    };
    for (String[] c : cases) {
      assertEquals(
          start + c[1] + end,
          Sanitizers.TABLES.sanitize("<table><tr><td><template>" + c[0]),
          c[0]);
    }
  }

  /** A browser ignores a cell with no table around it. */
  @Test
  void testStartTagEndsAnItemThroughACellWithoutATable() throws Exception {
    String[] names = {
        "button", "caption", "dd", "div", "dl", "dt", "h1", "h2", "li", "rt",
        "ruby", "td", "th", "ul" };
    PolicyFactory p = new HtmlPolicyBuilder().allowElements(names).toFactory();
    for (String cell : new String[] {"caption", "td", "th"}) {
      for (String[] c : new String[][] {
               {"<button><div><", "><button>x",
                "></div></button><button>x</button>"},
               {"<dl><dd><div><", "><dd>x</dl>",
                "></div></dd><dd>x</dd></dl>"},
               {"<h1><ul><li><h2><", "><h1>x",
                "></h2><h1>x</h1></li></ul></h1>"},
               {"<ruby><rt><", "><rt>x</ruby>", "></rt><rt>x</rt></ruby>"},
           }) {
        String output = p.sanitize(c[0] + cell + c[1]);
        assertEquals(c[0] + cell + "></" + cell + c[2], output);
        assertEquals("", problemOf(output), output);
      }
    }
  }

  /** The next nobr ends one that was left open, also in a closed block. */
  @Test
  void testNobrLeftOpenInAClosedBlock() {
    PolicyFactory p = new HtmlPolicyBuilder()
        .allowElements("dd", "div", "dl", "dt", "nobr", "p", "span")
        .allowWithoutAttributes("span").toFactory();
    assertEquals(
        "<div><nobr>a</nobr></div><nobr>c</nobr><p>e</p>",
        p.sanitize("<div><nobr>a</div><nobr>c</nobr><p>e</p>"));
    assertEquals(
        "<dl><dt><nobr>a</nobr></dt><dd><nobr>cy</nobr>z</dd><dt>b</dt></dl>",
        p.sanitize(
            "<dl><dt><nobr>a<dd><nobr>c<noscript>x</noscript>y</nobr>z"
            + "<dt>b</dl>"));
    // One in another is left out, but not if its text would be, too.
    String input = "<nobr>a<span>b<nobr>c</nobr>d</span>e</nobr>";
    assertEquals("<nobr>a<span>bcd</span>e</nobr>", p.sanitize(input));
    assertEquals(
        "<nobr>a<span></span></nobr><nobr>c</nobr>e",
        new HtmlPolicyBuilder().allowElements("nobr", "span")
            .allowWithoutAttributes("span").disallowTextIn("span").toFactory()
            .sanitize(input));
  }

  /** The one that a start tag ends can be around text that is left out. */
  @Test
  void testHiddenTextStaysHiddenAfterANestedItemOrButton() {
    PolicyFactory p = new HtmlPolicyBuilder()
        .allowElements("dl", "dt", "dd", "b", "button", "ul", "li", "p")
        .disallowTextIn("aside", "x-y").toFactory();
    for (String name : new String[] {"aside", "noscript", "object"}) {
      String start = "<" + name + ">";
      String end = "</" + name + ">";
      assertEquals(
          "<dl><dd>a</dd><dt>b</dt>c</dl>d",
          p.sanitize("<dl><dd>a" + start + "s<dt>b</dt>s" + end + "c</dl>d"));
      assertEquals(
          "<button>a</button><button>b</button>c",
          p.sanitize(
              "<button>a" + start + "s<button>b</button>s" + end + "c"));
    }
    assertEquals(
        "<dl><dd>ax</dd><dt>b</dt>yc</dl>",
        p.sanitize("<dl><dd>a<section>x<dt>b</dt>y</section>c</dl>"));
    // Formatting that goes on does not show it either.
    assertEquals(
        "<dl><dt><b>a</b></dt><dd><b>b</b></dd></dl>",
        p.sanitize("<dl><dt><b>a<dd><x-y>s</x-y>b</dl>"));
    assertEquals(
        "<dl><dt><b>a</b></dt><dd><x-y></x-y><b>b</b></dd></dl>",
        new HtmlPolicyBuilder().allowElements("dl", "dt", "dd", "b", "x-y")
            .disallowTextIn("x-y").toFactory()
            .sanitize("<dl><dt><b>a<dd><x-y>s</x-y>b</dl>"));
    // Also if a paragraph in the dt left the formatting open.
    assertEquals(
        "<dl><dt>x<p><b>a</b></p></dt><dd></dd></dl>",
        new HtmlPolicyBuilder().allowElements("dl", "dt", "dd", "p", "b")
            .disallowTextIn("dd").toFactory()
            .sanitize("<dl><dt>x<p><b>a</p><dd>s</dl>"));
    // An end tag there is not that of the element around the hidden text.
    assertEquals(
        "a",
        new HtmlPolicyBuilder().allowElements("i").disallowTextIn("li")
            .toFactory().sanitize("a<b><li>s<p><b>s</p>s</b>s"));
  }

  /** As in 20261228.1, what follows can stay in the element around the part. */
  @Test
  void testEndTagAfterATablePartWithoutATable() {
    PolicyFactory p = Sanitizers.TABLES.and(Sanitizers.LINKS)
        .and(Sanitizers.FORMATTING);
    String[][] cases = {
        { "<a href=/x><tr><td>a</td></tr></a>b",
          "<a href=\"/x\" rel=\"nofollow\"><table><tbody><tr><td>a</td></tr>"
          + "</tbody></table>b</a>" },
        { "<object><b><td></td></b></object>a",
          "<b><table><tbody><tr><td></td></tr></tbody></table>a</b>" },
        { "<object><b><td><head></head></td></b></object>a",
          "<b><table><tbody><tr><td></td></tr></tbody></table></b>a" },
        // The cell is still open, and this is one of the input.
        { "<b><td>a</b>c", "<b><table><tbody><tr><td>ac</td></tr></tbody>"
          + "</table></b>" },
        { "<b><table><tr></b><td>a</table>b",
          "<b><table><tbody><tr><td>a</td></tr></tbody></table>b</b>" },
    };
    for (String[] c : cases) { assertEquals(c[1], p.sanitize(c[0]), c[0]); }
  }

  /** Text stays after an element that is closed early, if it was allowed. */
  @Test
  void testTextInElementsThatAreClosedEarly() {
    PolicyFactory san = Sanitizers.FORMATTING.and(Sanitizers.BLOCKS);
    assertEquals(
        "<h2><p>p<b>s</b></p></h2><h3>x</h3>dfg",
        san.sanitize(
            "<h2><p>p<noscript>n<b>s<h3>x</h3>d</b>e</noscript>f</p>g</h2>"));
    assertEquals(
        "<h2><a href=\"/x\"><p>a<noscript></noscript></p><div>b</div>c d</a>"
        + "</h2>",
        san.and(new HtmlPolicyBuilder().allowElements("noscript", "a")
                .allowAttributes("href").onElements("a").toFactory())
            .sanitize("<h2><a href=/x><p>a<noscript><div>b</div>c</noscript> d"
                      + "</p></a></h2>"));
    PolicyFactory p = new HtmlPolicyBuilder()
        .allowElements("span", "nobr", "ul", "li")
        .allowWithoutAttributes("span").disallowTextIn("ul").toFactory();
    assertEquals(
        "<nobr>a<ul><li>b<span>scd</span>e</li></ul>f</nobr>g",
        p.sanitize("<nobr>a<ul><li>b<span>s<nobr>c</nobr>d</span>e</li>"
                   + "</ul>f</nobr>g"));
  }

  /** What hides the text in an object still does so after a body tag. */
  @Test
  void testDocumentTagInANoscriptInADroppedObject() {
    PolicyFactory p = Sanitizers.FORMATTING.and(Sanitizers.BLOCKS);
    assertEquals("", p.sanitize("<object><noscript><body>hello"));
    assertEquals(
        "d", p.sanitize(
            "<object><noscript><body>a</noscript>b</object>d"));
    assertEquals("hello", p.sanitize("<svg><object><body>hello"));
  }

  /** As in the next item, a link does not go on. */
  @Test
  void testLinkInAButtonWithoutAnEndTag() {
    PolicyFactory p = new HtmlPolicyBuilder()
        .allowElements("p", "b", "button", "a").allowWithoutAttributes("a")
        .toFactory();
    assertEquals(
        "<button><a>1</a></button><button>2</button>3",
        p.sanitize("<button><a>1<button>2</button>3"));
    assertEquals(
        "<button><b>1</b></button><b><button>2</button>3</b>",
        p.sanitize("<button><b>1<button>2</button>3"));
    StringBuilder in = new StringBuilder();
    for (int i = 0; i < 1000; ++i) { in.append("<button><a>x"); }
    in.append("</a></button><p>end</p>");
    assertTrue(p.sanitize(in.toString()).endsWith("<p>end</p>"));
  }

  /** The end tag of the inner svg ends the outer one if HTML ended it. */
  @Test
  void testInnerRootEndsTheOneAroundIt() {
    PolicyFactory p = new HtmlPolicyBuilder()
        .allowElements(
            "button", "h1", "svg", "foreignObject", "math", "mi", "ul", "div")
        .toFactory();
    String[][] cases = {
        {
          "<button><svg><foreignObject><svg><ul></ul></svg><svg><ul><button>x",
          "<button><svg><foreignObject><svg><ul></ul></svg></foreignObject>"
          + "</svg><svg><ul></ul></svg></button><button>x</button>",
        },
        {
          "<h1><math><mi><math><h1></math><math><h1>x",
          "<h1><math><mi><math><h1></h1></math></mi></math><math></math></h1>"
          + "<h1>x</h1>",
        },
        // Nothing starts after it, so this stays.
        {
          "<svg><foreignObject><svg><div>a</div></svg></foreignObject></svg>",
          "<svg><foreignObject><svg><div>a</div></svg></foreignObject></svg>",
        },
        // The inner one ends itself here.
        {
          "<svg><foreignObject><svg></svg><div>a</div></foreignObject></svg>",
          "<svg><foreignObject><svg></svg><div>a</div></foreignObject></svg>",
        },
    };
    for (String[] c : cases) {
      String out = p.sanitize(c[0]);
      assertEquals(c[1], out, c[0]);
      assertEquals(out, p.sanitize(out), c[0]);
    }
  }

  /** A browser forgets a link that is out of scope, and leaves it there. */
  @Test
  void testLinkInAHeadingThroughAnSvg() {
    PolicyFactory p = new HtmlPolicyBuilder()
        .allowElements("h2", "div", "a", "svg", "foreignObject")
        .allowWithoutAttributes("a").toFactory();
    assertEquals(
        "<h2><a><svg><foreignObject></foreignObject></svg></a><a></a></h2>"
        + "<h2>x</h2>",
        p.sanitize("<h2><a><svg><foreignObject><a></svg><h2>x"));
    for (String in : new String[] {
             "<a>1<svg><foreignObject><a>2</a></foreignObject></svg></a>",
             "<h2><div><a>1<svg><foreignObject><a>2</a></foreignObject></svg>"
             + "</a></div></h2>"}) {
      assertEquals(in, p.sanitize(in));
    }
  }

  /** The rule for items without a list holds if a policy lets lists through. */
  @Test
  void testNoItemIsLeftWithoutItsListWithACustomPolicy() {
    ElementPolicy keep = (elementName, attrs) -> elementName;
    PolicyFactory p = new HtmlPolicyBuilder()
        .allowElements("td", "li", "table").allowElements(keep, "ul")
        .toFactory();
    String in = "<td><li><table><th><li><tbody><li>";
    String want = "<table><td><ul><li><table></table><ul><li></li></ul>"
        + "<table></table></li><li></li></ul></td></table>";
    assertEquals(want, p.sanitize(in));
    assertEquals(want, new HtmlPolicyBuilder()
        .allowElements("td", "li", "table", "ul").toFactory().sanitize(in));
    // Those of a policy that gives lists another name stay.
    assertEquals(
        "<div><li>1</li><li>2</li></div>",
        new HtmlPolicyBuilder().allowElements("li", "div")
            .allowElements((elementName, attrs) -> "div", "ul")
            .toFactory().sanitize("<ul><li>1</li><li>2</li></ul>"));
  }

  /** A browser looks for the item to end before it ends the paragraph. */
  @Test
  void testItemInANoscriptInAParagraph() {
    PolicyFactory p = new HtmlPolicyBuilder()
        .allowElements("p", "noscript", "dl", "dd").toFactory();
    String in = "<dl><dd><p>1<noscript><dd>2</dd></noscript>3</p></dd></dl>";
    assertEquals(in, p.sanitize(in));
    assertEquals(
        "<dl><dd><p>1<noscript><dd>2</dd></noscript></p></dd><dd>3</dd></dl>",
        p.sanitize("<dl><dd><p>1<noscript><dd>2</dd><dd>3"));
  }

  @Test
  void testManyDroppedOptions() {
    PolicyFactory p = Sanitizers.BLOCKS.and(Sanitizers.FORMATTING);
    for (String options : new String[] {
             "<option>a<option>b</option>",
             "<option>a</option><optgroup label=q><option>b</optgroup>",
             "<select><option>a<optgroup><option>b</select>"}) {
      StringBuilder in = new StringBuilder();
      StringBuilder want = new StringBuilder();
      for (int i = 0; i < 400; ++i) {
        in.append(options).append("<p>x <b>y</b></p>");
        want.append("ab<p>x <b>y</b></p>");
      }
      assertEquals(want.toString(), p.sanitize(in.toString()), options);
    }
  }

  @Test
  void testNobrEndsAnOpenOne() {
    PolicyFactory p = new HtmlPolicyBuilder()
        .allowElements("nobr", "div", "b", "table", "td", "svg", "h1", "h2",
            "span")
        .allowWithoutAttributes("span").toFactory();
    String[][] cases = {
        { "<nobr>a<nobr>b</nobr>c", "<nobr>a</nobr><nobr>b</nobr>c" },
        { "<nobr>a<div>b<nobr>c</nobr>d</div>e</nobr>",
          "<nobr>a<div>b<nobr>c</nobr>d</div>e</nobr>" },
        { "<nobr><b>a<nobr>b</nobr>c</b></nobr>",
          "<nobr><b>a<nobr>b</nobr>c</b></nobr>" },
        // The end tag of the span would be left over.
        { "<nobr>a<div>b<span>c<nobr>d</nobr>e</span>f</div>g</nobr>h",
          "<nobr>a<div>b<span>cde</span>f</div>g</nobr>h" },
        // Without the first nobr, the h2 would end the h1.
        { "<h1><nobr>a<div>b<nobr>c</nobr></div><h2>d",
          "<h1><nobr>a<div>bc</div><h2>d</h2></nobr></h1>" },
        { "<nobr>a<svg><nobr>b", "<nobr>a<svg></svg></nobr><nobr>b</nobr>" },
        { "<nobr>a<table><td><nobr>b",
          "<nobr>a<table><td><nobr>b</nobr></td></table></nobr>" },
    };
    for (String[] c : cases) { assertEquals(c[1], p.sanitize(c[0]), c[0]); }
  }

  /** The tags are left out, and nothing else. */
  @Test
  void testTextOfATableThatThePolicyDropsIsKept() {
    ElementPolicy withClass =
        (elementName, attrs) -> attrs.contains("class") ? elementName : null;
    PolicyFactory custom = new HtmlPolicyBuilder()
        .allowElements(withClass, "table")
        .allowElements("tbody", "tr", "td", "p")
        .allowAttributes("class").onElements("table").toFactory();
    String in = "<table><tr><td>Hello</td><td>World</td></tr></table><p>Bye</p>";
    assertEquals("HelloWorld<p>Bye</p>", custom.sanitize(in));
    PolicyFactory tables = Sanitizers.TABLES.and(
        new HtmlPolicyBuilder()
            .allowElements("table").disallowWithoutAttributes("table")
            .toFactory());
    assertEquals("HelloWorldBye", tables.sanitize(in));
    PolicyFactory hidden = new HtmlPolicyBuilder()
        .allowElements("table", "tbody", "tr", "td")
        .disallowWithoutAttributes("table").disallowTextIn("td").toFactory();
    assertEquals("Bye", hidden.sanitize(in));
  }

  @Test
  void testTextRuleOfAnItemThatIsLeftOut() {
    PolicyFactory list = new HtmlPolicyBuilder()
        .allowElements("ul", "li").disallowWithoutAttributes("ul").toFactory();
    assertEquals(
        "<li>a</li><li>b</li>c",
        list.sanitize("<ul><li>a</li><li>b</li></ul>c"));
    PolicyFactory p = new HtmlPolicyBuilder()
        .allowElements("button", "li", "ol", "span", "svg")
        .disallowTextIn("li").toFactory();
    String out = p.sanitize(
        "<button><ol><svg><ol><button>b</button></ol></svg>"
        + "<li>secret</li>");
    assertFalse(out.contains("secret"), out);
  }

  /** An HTML tag in the SVG ends the dir, and the item is without a list. */
  @Test
  void testItemOfADirInSvgGetsAList() {
    PolicyFactory p = new HtmlPolicyBuilder()
        .allowElements("svg", "dir", "ul", "li").toFactory();
    assertEquals(
        "<svg><dir></dir><ul><li>a</li></ul></svg>c",
        p.sanitize("<svg><dir><li>a</li></dir></svg>c"));
    PolicyFactory unknown = new HtmlPolicyBuilder()
        .allowElements("svg", "template", "dir", "ul", "li").toFactory();
    assertEquals(
        "<template></template><svg><dir></dir><ul><li></li></ul></svg>",
        unknown.sanitize("<template></template><svg><dir><li>"));
  }

  @Test
  void testImpliedListItemIsNotPutDirectlyInATable() {
    PolicyFactory p = new HtmlPolicyBuilder()
        .allowElements("table", "tr", "td", "li").toFactory();
    String out = p.sanitize("<caption><noscript><ol><caption>");
    assertFalse(out.contains("<table><li>"), out);
  }
}
