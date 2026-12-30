# OWASP Java HTML Sanitizer Change Log

Most recent at top.
  * Release 20261230.1
    * Behavior change: URLs and CSS that your own `ElementPolicy` takes from the
      attributes of an element are now checked. An element policy runs after the
      attribute policies, so a `javascript:` URL that it copied from `title` to
      `href` came out unchecked. What it writes to a URL attribute, `style` or
      an SVG attribute that takes `url(...)` now has to be a URL or CSS that the
      builder allows, if it comes from the HTML. A value comes from the HTML if
      one of the attributes that your policy was given on that element has the
      whole value, alone or inside a longer value. A URL also comes from the
      HTML if its protocol and its host are both in those attributes. In a list
      of URLs, each is checked. If one URL in a `srcset` comes from the HTML,
      the sanitizer has to accept the whole list as it would in HTML, and commas
      in its URLs become `%2c`. The sanitizer writes such a URL or style in the
      same way as one in the HTML. For example, a space in a URL becomes `%20`,
      and `(` becomes `%28`.
      * `http:`, `https:`, `ws:`, `wss:`, `ftp:` and a URL that starts with `//`
        count as the same protocol here. A URL without a host, as in
        `x-app:open`, counts as one from the HTML if the HTML has its protocol,
        also at the end of a longer word.
      * For a `mailto:`, `tel:` or `sms:` URL, the address or number has to be
        in the attributes too. For a `data:` URL of type `text/plain`, or of an
        `image/`, `audio/`, `video/` or `font/` type, so does the media type.
        For any other type, such as `text/html` or `application/font-woff`, and
        for a URL that names none, `data:` is enough. That is also so for an SVG
        image in any element but `img`.
      * The sanitizer also recognizes a URL after one of these usual changes:
        other letter case, spaces, control characters or characters outside of
        ASCII left out, and percent-encoding added or decoded once, in UTF-8,
        ISO-8859-1 or the default character set of Java. It recognizes many
        combinations of them too, but not all.
      * So if your policy decodes or cuts a URL, joins one from two attributes,
        or changes it in more than one way, check the result yourself. The
        sanitizer can miss it. It may not recognize a URL after other changes,
        such as decoding Base64, decoding twice, converting a host to or from
        `xn--`, normalizing Unicode (which `URI.toASCIIString()` also does), and
        removing characters inside a URL, such as `..`. The same goes for CSS,
        also in an SVG attribute such as `fill`, that your policy
        percent-decodes, changes or adds something to, even a `;`, and also if
        it changes only a URL in it. There is one exception: if
        the `style` attribute that your policy was given has a `;` in a string
        or a URL, the sanitizer checks the whole new style. Then CSS or a URL
        that your policy added can be left out.
      * All other values, such as one that you put text in front of, are your
        own and are kept, except a `javascript:` or `vbscript:` URL in an
        attribute that holds one URL, even if you allow that protocol.
      * A URL of your own can be left out if its protocol and host are in the
        HTML too, as described above, and the builder does not allow it. So
        allow its protocol. For one that starts with `//`, allow both `http` and
        `https`.
      * Your `matching(...)` policies still do not see what an element policy
        writes.
      * The sanitizer can now call your element and attribute policies more than
        once for an element, for example for a `button` inside another. So the
        result of a policy must not depend on earlier calls.
      * The `attributeName` that your `ElementPolicy` gives an SVG animation may
        not name `style`, an attribute that takes a URL or `url(...)`, an event
        handler, `rel`, `target` or `xlink:show`. The name `marker` is now
        treated like `marker-start`, also in the HTML: a `url(...)` there, other
        than a fragment such as `url(#a)`, needs `allowUrlsInStyles`.

      If images or links now disappear, for example because your policy copies
      `data-src` to `src`, call `allowUrlProtocols` for the protocols that you
      want. With `and()`, a factory counts if it allows the element, or if it
      allows the attribute on all elements. Each of those that lists protocols
      has to allow them, also for URLs in styles, and one with
      `allowOnlyRelativeUrls()` allows only relative URLs. For an absolute URL,
      at least one of them has to allow its protocol, and for one that starts
      with `//`, both `http` and `https`. If one factory disallows the attribute
      on all elements, only those that allow the element count. If styles
      disappear, allow the properties with `allowStyling` and URLs in them with
      `allowUrlsInStyles`. `allowStyling(schema)` allows only what is in the
      schema, so also call `allowStyling()` to keep what `CssSchema.DEFAULT`
      has. But if your schema changes a property of `CssSchema.DEFAULT`, both
      calls together throw an exception. Then call only `allowStyling(schema)`,
      with a schema from `CssSchema.DEFAULT.withOverrides(...)`. Each of the two
      also keeps `style` attributes from the HTML, on all elements. Without
      either, the properties of `CssSchema.DEFAULT` are allowed here. Absolute
      URLs also need `allowUrlProtocols`. SVG attributes such as `fill` need
      `allowUrlsInStyles` too, for a URL that points outside the document. With
      `and()`, other factories can limit these styles too: one that calls
      `allowStyling`, as `Sanitizers.STYLES` does, one that allows `style` on
      all elements, and one that allows `style` on the element without a
      `matching(...)` policy. Each of them has to allow the property and, for a
      URL, to call `allowUrlsInStyles`. For an absolute URL, one of the
      factories that allow styling or `style` also has to call
      `allowUrlProtocols`. If your policy changes a URL that a policy of
      `allowUrlsInStyles` has rewritten, and copies it to another attribute, it
      can be rewritten twice. Of the attributes of other kinds that an element
      policy writes, the sanitizer checks only `attributeName`, and it still
      changes `rel` on links. Do not put text from the HTML into `onclick` or
      `srcdoc`, or into CSS that you put together.
    * Behavior change: an attribute that your `ElementPolicy` adds now replaces
      the one of the same name in the HTML. Before, the output had both, and
      browsers use the first. So a policy that adds an empty `sandbox` to each
      `iframe` had no effect on one that came with its own. Element policies
      that run later, such as those of a factory that you combine it with, now
      see only the new one. If one of those is a policy that ran before, and it
      would change the new value, the element is dropped. It is kept if that
      policy would also change its own result, as one that appends a class each
      time does. If two element policies give one attribute different values, a
      value that is not a constant of your program can lose, so do not combine
      such policies. If you add a class to those in the HTML, change the value
      that is there instead of adding a second `class`. If your policy changes
      the value from the HTML and also adds one of its own, it has to remove the
      one from the HTML.
    * Behavior change: `and()` now keeps a
      `disallowAttributes(...).globally()` on all elements. Before, the
      attribute was still allowed on an element that both factories allow, if
      the other one allowed it there. A
      `disallowAttributes(...).onElements(...)` is still not kept, as the
      20261227.1 entry says.
    * Behavior change: attributes without quotes or without a value are now
      read as browsers read them.
      * A space ends a value without quotes. `<img src=/a.png alt>` was an
        image at `/a.png%20alt`. `<p title=foo bar>` now has the title `foo`.
      * An attribute without a value is empty. It used to get its name as the
        value, so `<img alt>` came out as `<img alt="alt">`. Attributes that
        are on whenever they are there, such as `checked`, `disabled` and
        `controls`, still come out as `checked="checked"`. If a policy of
        yours does not accept an empty value, it now drops others that have
        none, such as `sandbox` and `download`. Accept an empty value too. An
        `iframe` that loses its `sandbox` is not restricted.
    * The output no longer closes elements of the page around it in these cases,
      even if you put the output in a `<div>` or a table cell: a `dt`, `dd` or
      `button` inside another through a `div`, a heading in a heading, a table
      directly in a table, parts of a `ruby`, a link through an `svg` in a
      heading, and elements in SVG or MathML that HTML inside them ends, also if
      one `svg` is inside another. The sanitizer now closes the outer element
      first, with all that is open in it, also through a cell or row that has no
      table around it. If a `nobr` is inside another with a `span` between them,
      the tags of the inner one are left out, with attributes such as a `class`.
      Its text is still in the outer one. For example,
      `<ruby>x<rp>(<rt>y<rp>)</ruby>` no longer comes out with one part inside
      the other, and neither do items of an `ol` or `dl` after an element that
      the policy drops. Before, a `col`, `colgroup` or `caption` in a `template`
      could end a table cell of the page, also with `Sanitizers.TABLES`. A start
      tag such as `<tr>` or `<html>` that browsers ignore inside an SVG or
      MathML element of the same name is now left out there. So is a `<frame>`,
      `<bgsound>` or `<form>`. Before, the end tag of such an element could end
      an element of the page. The README now says where to put the output.
    * Links, formatting and paragraphs end in other places. A link or other
      formatting that is still open at the end of a `dt`, `dd` or `button` now
      ends there, as in an `li`. The link does not go on in the next one, except
      as an `a` without its `href` if your policy allows that, and formatting
      such as `b` goes on without its attributes. Bold left open in a cell can
      go on after a table that the policy drops, also if text stands right in
      that table. If the policy drops a `dl` in a `dt` or `dd`, but not its
      items, the formatting around that `dl` ends at its first item. In SVG and
      MathML, in a `dialog` or `search` inside an element such as a `span`, and
      in a heading with only elements such as a `span` or `b` between it and the
      `p`, a block such as a `div` now usually ends the `p` around it, with the
      links and formatting in that. If your policy allows `html` but not `body`,
      text after a paragraph that a `<div>` now ends can be left out, like other
      text right in the page. Allow `body` too.
    * Lists and tables change too. The sanitizer leaves out a table part that
      would come out with no table around it, if the policy allows tables. That
      can be one from inside a dropped `noscript` or `template`, or one after
      the end of its table. If the policy drops a `table` because it has no
      attributes, or your own `ElementPolicy` drops it, its rows and cells are
      left out too. So is a table part from inside a dropped `noscript` or
      `template` that would come out directly in a cell, and a list item that
      would come out after the end of its list, if the policy allows `ul` and
      `li`. Their text stays, unless it was hidden before, as in a dropped
      `noscript` or `iframe`, or you disallow text in the list or table. A list
      item in a table but in no cell of it now comes out beside the table. Items
      of a `dir`, or of an `ol` that the policy does not allow, now get a `ul`
      if the policy allows `ul` and `li`. Text is no longer lost after a table
      in a cell, for example if that table has a `select` in a cell that the
      policy drops, or in the second cell of a row that comes out without its
      table. If the policy allows tables but no `caption`, text after a table
      inside a caption in a dropped `noscript` can be left out, now also if a
      `select` comes before that table.
    * In broken HTML, or if your policy allows `tr` or `td` but no `table`, or
      `dt` or `dd` but no `dl`, some text that `disallowTextIn` or a dropped
      `object` hid before can now come out, and some other text can be left out.
      Examples are a cell with no table around it, an `option` with no `select`
      around it, and a `dt`, `dd`, heading or `button` inside another.
    * A `select` that the policy drops now ends with its end tag if only options
      are in it, or a list whose items have end tags. Before, the next list item
      came out inside the one with the `select`, and a cell could fall out of
      its table. The text of a dropped `script`, `style`, `title` or `iframe`
      after it is now left out, as it is elsewhere. Many such selects no longer
      use up the nesting limit. A `</li>` now also ends a `select` that the
      policy keeps, if the `select` holds only text, an open `optgroup`, or
      something after its options.
    * If an element policy adds or changes URLs or styles, the new checks take
      time. Attributes made to be slow can take about two seconds for a million
      characters, or more if the policy writes many URLs to one element. The
      time grows in proportion to the length. Ordinary pages take a small part
      of that. To set a bound, limit the length of the HTML that you accept.
    * The output no longer grows out of proportion when a custom element
      policy renames a table part to `table`. It could be 600 times as long
      as the input.
    * Combining hundreds of factories with `and()` is fast again if they
      share a check, after recent releases made it slow. A tag with thousands
      of attributes no longer takes long to report to an
      `HtmlChangeListener`.
    * A preprocessor may now pass on a fixed-size list, such as one from
      `Arrays.asList`, for the attributes, and so may code that sends tags
      directly to the result of `PolicyFactory.apply`. The sanitizer threw an
      exception for some input.
    * A preprocessor, and a `Policy` of your own that you pass to
      `HtmlSanitizer.sanitize`, get the new values of attributes without quotes
      or without a value too. `</br>` now reaches them as a start tag of `br`,
      not as an end tag.
    * An `HtmlChangeListener` can get different reports. For example, it now
      hears of an attribute if your `ElementPolicy` replaces it with a value
      that the sanitizer then drops, of attributes that come after a value
      without quotes, of an `a` for each `dt` or `dd` after one that left a link
      open, and of table parts that are now left out.
    * SVG links with `xlink:show="new"` now get `noopener` and `noreferrer`
      like links with a `target`, and SVG animations can no longer change
      `xlink:show`. The `environmentmap` attribute of `model`, which Safari
      loads, is now checked as a URL.
    * `CssSchema.intersection` no longer widens a vendor-prefixed property,
      such as `-webkit-mask-image`, that one schema restricts and the other
      only has without the prefix. If one schema has the property with
      the prefix and the other only without it, it now stays allowed with the
      prefix. A quoted string is no longer turned into a URL if one of the two
      schemas allows no quoted string there. `and()` does the same.
    * `allowElements(x)` followed by `disallowElements(x)` no longer cancels
      a `disallowTextIn(x)` of a factory that it is combined with.
      `disallowElements(x)` followed by `allowElements(x)` never did.
    * More valid HTML and CSS is kept:
      * One font or background that a style may not use no longer loses the
        others in the list. A stray comma in a list, as in
        `font-family: Arial,`, is now removed, so browsers apply a style that
        they ignored before. In the `font` shorthand, a first font that is
        dropped still leaves its comma, and browsers ignore the style.
      * `srcset` accepts `a.png, b.png 2x`, and URLs with commas in them, as
        in `w_300,h_200/a.png, b.png 2x`. The commas in those come out as
        `%2c`, as before. A `data:` URL, if the policy allows it, now keeps
        its commas. With `%2c` for them it did not work.
      * The `usemap` of an image keeps the name of the map, if it starts with
        `#`. Spaces at its start and end are still left out.
      * `&#8217t` is read as an apostrophe and a `t`. A number that is too
        large is read as an unknown character, not as an unrelated one.
        A name without its semicolon is read only if browsers read it. So
        `&Notebooks`, `&Copy 2020` and `&NBSP` stay as they are, while
        `&copy 2020` is still a copyright sign.
      * `</br>` is read as a line break.
      * `matching(false, "a", "a")` no longer throws on Java 10 and later.
    * A CSS value with a semicolon inside a function is now dropped as a
      whole.
    * The eBay example allowed other hosts, such as `//other.example/`, where
      it meant only local URLs. If you copied it, copy the new `ONSITE_URL`.
    * Corrected Javadoc, among other things on `allowUrlsInStyles`, whose
      second call replaces the first, on what `and()` does with settings that
      differ, and on the constants of `CssSchema`.
  * Release 20261228.1
    * Behavior change: if you use the same check or cleanup both before and
      after a rewrite, for example in two factories joined with `and`, it may
      now also check the rewritten value. Before, it ran only once, at its
      first use. Some attributes, links, URLs in styles or elements that were
      kept may now be dropped. An element policy then sees the element
      without the dropped attribute. Grouping matters: if both factories have
      the same check followed by the same rewrite, the check still applies
      only to the original value.

      An ordinary attribute or element policy, such as your own lambda or a
      `FilterUrlByProtocolAttributePolicy`, still rewrites only once.
      (A policy from `CssSchema.toAttributePolicy()` is not itself called
      again, but a function that you give it to check URLs can be.) Two
      policies are the same if they are one object or compare equal. Two
      lambda expressions with the same code are usually different policies,
      but Java does not guarantee that.
      To check a changed value, the sanitizer may call a repeated policy
      again, possibly several times. Keep it free of side effects. Its result
      must not depend on how often it runs.

      A recheck can reject the value but never rewrites it. A
      `RuntimeException` during a recheck counts as a rejection. If the
      policy would clean up the value and then accept the cleaned value
      unchanged, the sanitizer drops the value. Do not rely on rechecks of a
      policy that needs several passes to clean up a value: an unclean value
      can get through.

      If something now disappears, replace the later check with a different
      one that accepts what the old one does and also what the rewrite
      returns. The new check accepts those values wherever the old one was
      used, also where no rewrite ran first: on other elements if it is set
      with `globally()`, and when its factory is used alone or in another
      `and`. Do this only if they are acceptable there. If the later check
      should clean up the value again, use an unequal object there. Another
      `FilterUrlByProtocolAttributePolicy` with the same protocols is equal,
      so wrap it: `(e, a, v) -> filter.apply(e, a, v)`.

      Do not simply remove the later check. Its factory may also be used
      alone or in another `and`, and a check set with `globally()` also covers
      elements that only another factory allows.

      Ordinary policies set with `globally()` run after the element's own
      ordinary policies in the same factory, so they can repeat a check too.
      In `a.and(b)`, if only `b` allows an element, the global ones of `a`
      still run after those of `b` for it, so the checks in `b` may miss
      what they rewrite. If `a` rewrites an attribute globally, check the
      result in the same global rule, after the rewrite.
    * Two `FilterUrlByProtocolAttributePolicy` objects still compare equal if
      they allow the same protocols. Two instances of a subclass no longer
      do, even through `super.equals`, so both now run. Either one can reject
      a value, and if both rewrite it, it is rewritten twice. To run only
      one, reuse one instance, or override `equals` to compare your own
      settings, including your own copy of the protocols, without calling
      `super.equals`.
  * Release 20261227.1
    * A preprocessor from `withPreprocessor(...)` now also runs when you pass
      a policy from `HtmlPolicyBuilder.build(...)` or `PolicyFactory.apply(...)`
      to `HtmlSanitizer.sanitize`, which used to skip it without notice.
      This includes a policy from `HtmlChangeReporter.getWrappedPolicy()`.
      If you pass that preprocessor as the third argument to make up for it,
      your code works as before: what you pass runs first, and then those of
      the policy's preprocessors that it does not include.  They are compared
      as objects, so if you pass a new object that does the same job, both
      run.  If the builder has several, pass all of them in order or none: one
      that you leave out runs after what you pass, even if the builder has it
      first.  You can stop passing it, unless you combine it with another one
      that has to run after it.
      If you wrap the policy in a `Policy` of your own, the sanitizer still
      cannot see the preprocessor, so do pass it as the third argument.
      An `HtmlChangeListener` on these paths no longer hears of what the
      preprocessor removes first.
    * The built-in URL, CSS and SVG checks now run after every custom
      attribute policy.  Before, a policy that implements
      `JoinableAttributePolicy`, or one from `CssSchema.toAttributePolicy` on
      an attribute other than `style`, could run after the check, and what it
      returned was not checked.  Such a policy can now receive a value that
      the check would reject, such as `javascript:alert(1)`, as other
      `matching(...)` policies do.  If it builds a new URL from the old one,
      as a redirector does, it has to check the protocol itself first.  The
      Javadoc of `matching` shows how.
    * On `style`, a policy from `CssSchema.toAttributePolicy` now always runs
      before the builder's own CSS check.  The URL that its function returns
      now has to pass the `allowUrlsInStyles` policy, which could see the
      original URL instead before.  Make that policy accept the URLs that your
      function returns, such as those of a proxy, or they are dropped.  If it
      decides by the original URL, for example by its host, make the same
      check in your function.  The function also receives URLs in properties that the
      builder then drops.
    * The check on an SVG animation's `attributeName` also runs after custom
      policies now, so it checks the name that they return.  A custom policy
      now sees names that the check would reject, and may replace one with a
      name that the check allows.
    * After `and()`, an SVG animation can no longer change an attribute that
      either policy disallows globally, or limits with `matching(...)`, even
      on just one element that it allows.  `and()` does not keep a
      `disallowAttributes(...).onElements(...)` if the other policy allows
      the attribute globally, so that alone does not stop the other policy's
      animations.
    * Links now also get their `rel` values when a custom element policy
      renames another element to `a`, or adds `href`, `target` or `rel` in
      upper case.  After `and()`, a renamed element gets the values that the
      combined policy requires on `a`, and a `JoinableElementPolicy` from
      one factory can no longer run after the `rel` values are added.
    * `!important` with no allowed value in front of it, as in
      `position:!important`, no longer keeps the name of a CSS property that
      the policy does not allow.  `color:!important red`, which browsers
      ignore, is now `color:red`.
    * SVG `image` is now dropped inside an HTML `select`.  Browsers that
      follow the older parsing rules for `select` could turn one there into
      an HTML `img`, which the policy may not allow.
    * An element that a custom element policy renames to `style`, `script` or
      `iframe` no longer keeps its text inside `svg` or `math`, unless the
      policy calls `allowTextIn` for the new name.  That was already the rule
      elsewhere.
    * Control characters and other characters that the output leaves out are
      now removed before an attribute policy sees the value, when a
      preprocessor or other code passes them.  Parsed HTML never held them.
      In URL attributes such as `href`, a custom policy still sees them, and
      the built-in check percent-encodes them afterwards.  An SVG attribute
      that takes a CSS URL, such as `fill`, is dropped if a custom policy
      returns one.
    * A URL that the function given to `CssSchema.toAttributePolicy` returns
      has such characters percent-encoded now, so that it cannot become
      another URL when they are left out.  The function is no longer called
      with the empty string, as its Javadoc says.
    * Docs: the preprocessor example in the README took time quadratic in the
      number of attributes of a tag.  If you copied it, replace `attrs.get(i)`
      with an iterator, as the example does now.
    * Docs: the Javadoc of `allowStyling()` said that styled content cannot
      cover anything else on the page.  It can, for example with a very large
      `outline`.  The Javadoc now says so and recommends a block container
      that clips what is inside it.
    * Docs: the README has Maven and Gradle examples, a Java compatibility
      table, the supported versions policy and a guide to upgrading from
      20240325.1.  The Maven guide recommends pinned versions, no longer
      version ranges.  The release workflow keeps the README's installation
      examples and Javadoc link current.
    * The first `matching(...)` policy to run on a URL attribute such as `href`,
      `src` or `srcset` sees the value without the HTML whitespace around it.
      From 20260921.1 to 20261226.1 it saw the spaces, tabs and line breaks
      there, which the URL protocol guard trimmed afterwards, so a policy that
      rejects URLs by how they start let
      `<a href=" https://blocked.example/">` through.  In 20240325.1 an
      ordinary policy on `href` did not see them either.  Now that holds for
      every attribute that the guard trims, and for a policy on an element
      whose attribute is also allowed globally.  The guard still runs after
      these policies, which still see parentheses as written and protocols
      that the builder does not allow.  A first policy that rejected a URL
      only for the whitespace around it now accepts it, one that requires that
      whitespace no longer matches, and one that rewrites the value gets it
      trimmed.
      Issue #555.
  * Release 20261226.1
    * `allowAttributes("style").onElements(...)` with neither
      `allowStyling` nor a `matching(...)` policy of your own now vets the
      CSS against `CssSchema.DEFAULT`, as `.globally()` does.  It used to
      pass the value through unchanged.  The CSS is now rewritten, properties
      outside that schema, such as `display` and `position`, are dropped, and
      so is every `url(...)` unless the policy calls `allowUrlsInStyles`;
      absolute URLs also need `allowUrlProtocols`.  Values the schema does
      not allow, such as `var(...)`, are dropped too.  When nothing is left,
      the `style` attribute goes, and with it the tags of an `a`, `font`,
      `img`, `input` or `span` that has no other attribute, unless
      `allowWithoutAttributes` names it; their content stays, so text that
      `<span style="display:none">` hid is shown.  To allow more properties
      on these elements only, pass
      `CssSchema.union(CssSchema.DEFAULT, extra).toAttributePolicy()` to
      `matching`.  That drops every `url(...)`; to keep some, pass
      `toAttributePolicy` a function that vets them.  To allow them on every
      element instead, call
      `allowStyling(CssSchema.union(CssSchema.DEFAULT, extra))`, which
      follows the two URL settings above.  GHSA-5595-6v3p-453q.
    * `PolicyFactory.and` can keep less CSS because of that.  A factory that
      allows `style` with a bare `onElements` now counts as using
      `CssSchema.DEFAULT` and its own URL settings, so on those elements the
      combined policy keeps only what these and any style policy of the
      other factory both allow.
    * A form no longer takes in the part of the page that follows the
      sanitized output.  A form end tag, or a second form, inside a table in
      a form made the output hold an empty `<form></form>` there, and a
      browser then ignored the end tag of the form around the table: with a
      policy that allows `form` and table elements, later fields and buttons
      of the page belonged to the form from the input.  The end tag of an
      SVG or MathML form inside an HTML form, or of an SVG or MathML form or
      template inside an HTML template, could do the same.
      GHSA-hfjw-hcgj-385x.
    * To do that, some form markup now changes.  A table in a form no longer
      holds an empty form, except in a `template`, where it does no harm.
      Sometimes the input ends a form that the output has to keep open, as
      with a `</form>` inside its table.  A later form then closes that one
      first, with any table in it, so one table can come out as two.  It is
      dropped instead if it starts in a table, outside that table's cells and
      captions, or if an element policy made it from another element.  As
      before, outside a `template`, a form inside one that the input has not
      ended is dropped.  SVG and MathML forms and templates that could cause
      the same problem are dropped and their content is kept.  A change
      listener is told what is dropped.
    * An `object`, `applet` or `marquee` in the output no longer makes a link
      or other formatting element wrap what follows the output.  With a
      policy that allows these and table elements, a browser could close one
      without its end tag.  A link around it, in the output or in the page,
      then did not see its own end tag, and the browser reopened it around
      the rest of the page.  GHSA-fxg9-3c4x-hx6v.
    * To do that, table elements and `template`s are now sometimes dropped
      inside an `object`, `applet` or `marquee`.  This applies for the rest
      of the input once the output holds a `template`, or a table element
      out of place: a `table` in another table but not in a cell or caption,
      or any other table element with no table around it, or with a cell,
      caption, `object`, `applet`, `marquee`, `svg` or `math` between it and
      the table.  One that would be the first of these, inside an `object`,
      `applet` or `marquee`, is dropped too.  The text of dropped cells runs
      together as text of the `object`, and is dropped if the policy
      disallows text there.  A `template` in one of these is always dropped,
      so whatever the policy keeps of its content is no longer inert.
      Tables in an `object` are otherwise kept.
    * Text that a preprocessor or other caller supplies can no longer end a
      kept element such as `title` early from inside a `style` in it.  A `<`
      followed by a form feed stayed in the text, because whitespace after a
      `<` starts no tag, but the renderer elides the form feed.  The same held for a
      form feed, or another character the renderer elides, between a `<` and
      a tag that is removed from the text.  Parsed HTML holds no such
      character by then and was not affected.  GHSA-w86w-3vj4-3qcv.
    * An attribute or element policy that runs out of stack rejects the
      attribute or element, instead of letting a `StackOverflowError` out of
      `sanitize()`.  Java matches a repeated group such as `(?:a|b)*` by
      recursion, so any use of such a pattern in `matching(...)` could.  The
      eBay example had one, which failed at about 3,000 characters of `alt`
      text, and no longer recurses.
    * A table part inside an element that the policy renames to a list no
      longer runs the tag balancer out of stack.  With `template` renamed to
      `ul` and `g` allowed, `<template><g><col>` let a `StackOverflowError`
      out of `sanitize()`, in every release since 20260921.1.
    * A caller that drives the policy from `PolicyFactory.apply` itself, and
      so without the nesting limit of `sanitize`, no longer takes quadratic
      time for many `form` start tags in deeply nested elements, or many
      `input` or `select` start tags in many open cells.
  * Release 20261223.1
    * Many unclosed `svg` or `math` tags that the policy does not allow no
      longer make later `li` tags take time quadratic in the input.  Each
      `li` start tag walked all of them: 64,000 `<svg>` tags and then
      64,000 `<li>` tags, 576 KB in total, took over three seconds under
      any policy that does not allow the root, including those in
      `Sanitizers`, in every release since 20260921.1.  Reported by LUECAT
      (@luecat).  GHSA-3473-5gxv-83qc.
    * Other steps whose cost grew with elements the policy dropped, or
      closed early in the output, are fixed with it.  Under a policy that
      allows `svg` but not `math`, or the reverse, text and other elements
      inside the allowed root took quadratic time in the same way.  So did
      an end tag for an element that is not open in the policy, such as the
      second one sent for some implied tables, under any policy; 20240325.1
      and 20260313.1 do this too.  So did looking for an open form, list,
      table, paragraph or template, and for the element that an end tag in
      SVG or MathML closes.
    * An `input` tag with many attributes inside an SVG or MathML
      integration point in a table no longer takes time quadratic in the
      tag.  The check for `type=hidden` read the attributes, a linked list,
      by index: 40,000 attributes, 348 KB, took seven seconds under any
      policy, in every release since 20260921.1.
    * With a change listener, a policy that keeps the text of an element
      such as `style` no longer takes quadratic time to report many `<`s
      dropped from it.
    * None of these changes alters sanitized output, or what a change
      listener is told.
  * Release 20261110.1
    * The renderer writes `xmp`, `listing` and `plaintext` as `pre`, and a
      browser ends SVG and MathML content at `pre` although not at `xmp` or
      `plaintext`.  The sanitizer tracked the output context under the name
      the policy gave, so after an `xmp` or `plaintext` inside `svg` or
      `math`, written so or produced by an element policy, it still took the
      output for foreign content, and kept a following `image` that the
      browser then built as an HTML `img`.  This bypassed the `image` check
      added in 20261107.1 in policies that allow `svg` or `math`, `image`,
      and `xmp` or `plaintext`, but not `img`.  With the library's renderer,
      the output context now follows the name the renderer writes.  A
      postprocessor or receiver that does not extend
      `HtmlStreamEventReceiverWrapper` still gets the policy's name; since
      it may pass that on to the renderer, an `xmp` or `plaintext` that
      would be SVG or MathML under its own name now makes the output
      context unknown for it, and later `image` elements are dropped.
      Reported by Irhas Abdul Rosyid (@analisaperlengkapan).
    * A `template` written where the output context was already unknown,
      for example after an earlier `template`, started a known context of
      its own.  Inside `math` a browser makes it a MathML template, so an
      `svg` in it is MathML and its `mtext` a text integration point, where
      `image` builds an HTML `img`; the sanitizer took that `image` for SVG
      and kept it.  Such a template's content now starts unknown, so
      `image` elements in it are dropped, including SVG images in a
      `template` that follows another.
    * A browser reads the content of an HTML `title`, `textarea`,
      `noscript` (with scripting on), `noembed` or `noframes` as text up to
      the first end tag of the same name, in any case and whatever element
      wrote it.  An element of that name kept inside one, such as an SVG
      `noscript` in `<noscript><svg><noscript></noscript>`, ended it early,
      and what followed reached the browser as HTML while the sanitizer
      still took it for SVG, so an `image` there became an HTML `img`.  An
      element of such a name is now dropped inside an open one.
    * A `caption`, `col`, `colgroup`, `tbody`, `thead`, `tfoot`, `tr`,
      `td` or `th` start tag that comes before any other start tag in a
      `template`'s content switches a browser to a table mode there, where `math` and `svg` are ignored or
      placed elsewhere.  The sanitizer took the content for body, so an
      `image` in a nested `template` or after a `desc` there was kept and
      built as an HTML `img` in the template's content.  Such a tag in a
      template now makes the output context unknown, and later `image`
      elements in that template are dropped.
  * Release 20261107.1
    * Percent-encode NUL, DEL, C1 controls, noncharacters and lone surrogates
      in event-stream, preprocessor- or policy-supplied URL attribute values,
      so dropping one cannot create an authority after relative-URL validation.
      NUL is now `%00` instead of being silently deleted.  Parsed HTML already
      had these code units removed while decoding, before URL validation.
    * Clarify that explicitly allowed event handlers, iframe `srcdoc`, and
      meta `http-equiv`/`content` can carry active content that policy authors
      must vet.  Correct `HtmlPolicyBuilder`'s claim that it removes all embedded
      JavaScript.  Sanitization behavior is unchanged.  Closes #525.
    * Keep `image` only in known foreign content.  Outside it, browsers build
      an `<image>` start tag as the HTML `img` element, so allowing SVG
      `image` no longer lets an `img` through.  Explicit element policies that
      rename `image` to `img` are unchanged.  SVG images remain supported in
      known foreign content; once output context is unknown (for example,
      after a retained `template`), later `image` elements are dropped even
      inside a new `svg` root.  MathML `annotation-xml` integration points
      are judged by the `encoding` attribute as rendered: its name in any
      case and its value after renderer elision, including attributes
      supplied by element policies, event-stream callers and preprocessors.
      Foreign-content breakouts from `font` likewise recognize attribute
      names in any case after element policies run.
    * The URL in a CSS `url(...)` is now read as browsers read it.  A URL
      parser drops the spaces and control characters at either end of a
      URL, and tabs and newlines anywhere in it, so `url(' a.png ')` and
      `url('a\9 .png')` load `a.png`.  The sanitizer percent-encoded them
      into the URL it vetted and emitted instead: `url('%20a.png%20')`
      names another resource, and `fill="url(' #g ')"` was dropped,
      because `%20#g%20` is not a reference into the document.  It now
      drops them before vetting.  It also reads NUL as U+FFFD, as CSS
      does, and a tab after `url(` as white-space.  In a quoted URL, an
      escaped line break now continues the line.  An unescaped one makes a
      bad string, which a browser drops with its whole declaration, so the
      URL is dropped.  A string that
      `style` takes as a URL is read the same way.  This affected `style`
      and the SVG presentation attributes.  It was never unsafe: the
      output always named the URL the policy had vetted.  Spaces inside a
      URL are still percent-encoded.  Closes #529.
  * Release 20261103.2
    * `url(...)` in SVG presentation attributes is now vetted as it is in
      `style`.  `fill`, `stroke`, `filter`, `clip-path`, `mask`,
      `marker-start`, `marker-mid`, `marker-end` and `cursor` take a CSS
      value that can name a resource with `url(...)`, and browsers fetch
      it when the page loads, as they do a `url(...)` in `style`.  The
      sanitizer gave them no guard, so a policy that allowed one of them
      passed any URL in it through, whatever `allowUrlProtocols`,
      `allowOnlyRelativeUrls()` or the default guard said:
      `<rect fill="url(https://attacker.example/x.svg#p)">` made Chrome
      fetch that URL under a relative-only policy.  Their values are now
      tokenized as CSS, and each `url(...)` in them must pass what one in
      `style` must: the policy given to `allowUrlsInStyles`, which rejects
      every URL unless one was given, then the URL protocol guard, and the
      2048-character limit.  A reference into the same document, such as
      `url(#gradient)`, loads nothing and is always kept.  The value is
      emitted in the normalized form that was vetted, for example
      `url('#gradient')`.  CSS can also take a URL from a string inside a
      function, as `image-set()` does, so a value that calls a function
      outside an allowlist of color, math, filter, shape and gradient
      functions and `var()` is dropped, as is a value with a token that no
      single property value needs, such as `;`, `:` or a brace, or one
      with a rejected URL.  As guarded attributes, the nine can no longer
      be the target of an SVG animation, so a policy that animates `fill`
      or `stroke` with `set` or `animate` loses that animation.  Policies
      that allow none of them, including every policy in `Sanitizers`, are
      unaffected.  GHSA-76cc-622x-jwm4.
  * Release 20261103.1
    * `imagesrcset` and `ping` now get the URL protocol guard.
      `imagesrcset` is the `srcset` of `<link rel=preload as=image>`, with
      the same syntax, and browsers fetch its URLs as soon as the page
      loads, but the guard that checks each URL in `srcset` was registered
      under `srcset` only.  So a policy that allowed `imagesrcset` passed
      any URL in it through, whatever `allowUrlProtocols`,
      `allowOnlyRelativeUrls()` or the default guard said, while the same
      URL in `srcset` was dropped.  `ping`, a list of URLs on `a` and
      `area` that the browser sends a request to when the link is
      followed, was not guarded either.  `imagesrcset` now gets the
      `srcset` guard, so it is also parsed as `srcset` is: a value that
      parser rejects, such as a candidate with two descriptors, is dropped,
      and commas inside its URLs are percent-encoded.  `ping` and
      `attributionsrc`, another list of URLs, get a guard that checks each
      URL in the list and drops those the policy does not allow, and drops
      the attribute when none is left.  A list with no URL in it is kept
      empty, since an empty `attributionsrc` registers attribution with the
      element's own `src` or `href`.  As guarded attributes, the three can no
      longer be the target of an SVG animation.  Policies that allow none
      of them, including every policy in `Sanitizers`, are unaffected.
      Reported by Irhas Abdul Rosyid (@analisaperlengkapan).
      GHSA-x759-2xw8-gp4m.
  * Release 20261102.2
    * An SVG animation can no longer rewrite a URL attribute.  `set` and
      `animate` write the values in their `to`, `from`, `by` and `values`
      attributes into the attribute their `attributeName` names, on their
      parent or on the element their `href` targets, and the sanitizer
      vetted those values only as plain strings.  So a policy that
      allowed `attributeName` and `to` on `set` let
      `<a href="#"><set attributeName="href" to="javascript:alert(1)"/>`
      through, and Chrome runs the script when the link is clicked.
      Since an animation can write any value into its target on any
      element, `attributeName` may now name only an attribute the policy
      keeps whatever its value and on every element: one allowed
      `globally()` with no `matching` constraint, not disallowed or
      narrowed on any element, needing no guard (so not `href`,
      `xlink:href`, the other URL attributes, `style` or `srcset`), and not
      `rel` or `target`, from which the sanitizer decides a link's rels.
      Other values of `attributeName` are dropped, so a policy that
      animates an attribute it allows only on some elements now has to
      allow that attribute globally.  The same holds for a CSS property
      animated with `attributeType="CSS"`: its name has to be allowed as
      an attribute.  Policies that do not allow
      `attributeName`, including every policy in `Sanitizers`, are
      unaffected.  GHSA-ppfr-7xq6-p6c2.
  * Release 20261102.1
    * `xlink:href` now gets the URL protocol guard that `href`, `src` and
      the other URL attributes get.  A policy that allowed it on SVG
      elements, as SVG links need, passed any URL in it through unchecked,
      so `<svg><a xlink:href="javascript:alert(1)">` reached the browser
      and ran when clicked, despite `allowUrlProtocols("http", "https")`,
      `allowOnlyRelativeUrls()` or the default guard, while the same URL in
      `href` was dropped.  The guard also now matches an allowed attribute
      name in any case: the sanitizer keeps the case of namespaced names,
      so a policy that allowed `XLINK:HREF` emitted it unguarded, and
      browsers lower-case it to `xlink:href`.  An SVG link whose URL is in
      `xlink:href` now also gets the `rel` values that
      `requireRelNofollowOnLinks()` and `target` add to an `href` link,
      which it was missing.  Policies that do not allow `xlink:href` in
      any spelling, including every policy in `Sanitizers`, are unaffected.
      Reported independently by Irhas Abdul Rosyid (@analisaperlengkapan),
      and by @sysmustang and @cipa5.  GHSA-643j-x48g-g86p.
  * Release 20261031.1
    * One tag carrying many attributes no longer takes time quadratic in
      the tag.  The sanitizer keeps a tag's attributes in a linked list,
      and the pass that drops repeated names read that list by index, so
      it walked the list once per attribute: 700 KB of `href=x` on one tag
      took over thirty seconds, under any policy that allows an attribute,
      including `Sanitizers.LINKS`, in every release since 20151202.2.
      Two more paths were quadratic in the same way.  With an
      `HtmlChangeListener`, matching each rejected attribute to the input
      for the report scanned the tag's attributes from the first, so
      80,000 `href=x onclick=y` pairs took over ten seconds.  And when a
      preprocessor passed the policy an `ArrayList`, removing each
      rejected attribute where it stood shifted the rest of the list.
      Each pass is now linear, and the output and reports are unchanged:
      the first copy of each name is kept, as browsers do.  Reported by
      Irhas Abdul Rosyid (@analisaperlengkapan).  GHSA-47x2-9gq9-jg3m.
  * Release 20261011.1
    * The jar passes a Java 8 build's bytecode check again.  Since
      20260921.1 bundled the shims into it, its root held two classes
      compiled for Java 10, `org.owasp.shim.ForJava10AndLater` and an empty
      `org.owasp.shim.Notice`, so a Java 8 project that runs the Maven
      Enforcer rule `enforceBytecodeVersion` with `maxJdkVersion` 1.8 failed
      on this dependency unless it ignored them.  `ForJava10AndLater` now
      ships in `META-INF/versions/10/` of the jar, which is already
      multi-release, and `Notice` is left out.  That rule in its default,
      non-strict mode, and Java 8 and 9, ignore the versioned directory,
      while Java 10 and later find the shim there as before, so which shim
      each runtime uses is unchanged.  An `ignoreClasses` workaround for
      these two classes can be removed.  The build fails if any class in the
      jar is newer than Java 8 outside `META-INF/versions/`, and CI now runs
      the packaged jar on Java 8.  Closes #515.
  * Release 20260924.2
    * Follow-ups to the CSS nesting limit in 20260924.1, with no change in
      output.  The CSS lexer keeps a bound on its search for a close
      bracket's partner, so that if its count of open brackets ever
      drifted, the bracket would be dropped rather than an exception thrown
      out of `sanitize()`.  And the limit is now documented as able to drop
      valid CSS: it counts functions after a semicolon inside a function,
      such as the later branches of `if()`, which the parser never reads,
      so such a declaration can be dropped whole for nesting the parser
      would not have reached.
  * Release 20260924.1
    * A CSS declaration whose value nests functions more than sixteen deep
      is dropped whole instead of parsed.  The CSS grammar recurses once per
      function, so a style attribute that nested functions without bound
      overflowed the thread's stack, about 60 KB of `rgb(` on a default-sized
      stack and 5 KB on a 256 KB one, and the `StackOverflowError` escaped
      from `sanitize()`.  Nothing in the schema has a use for anything like
      that depth.  The declarations before and after the deep one are kept.
    * The CSS lexer drops a close bracket that has no open partner without
      walking the stack of open brackets, so a run of unmatched closes after
      a run of opens no longer takes time quadratic in the input: 320 KB of
      `(` then `]` took twenty seconds.
  * Release 20260922.1
    * CSS URLs in style attributes now percent-encode single quotes,
      backslashes, and control characters after rewriting so they stay
      within their quoted URL value.
  * Release 20260921.1
    * A list item start tag closes the list item that is open, as a browser
      does, even when a formatting element such as `b` is open inside that
      item: the two items come out as siblings, with the formatting
      reconstructed inside the second, instead of the second item and every
      one after it nesting a list deeper inside the first.  The walk down
      the stack for the item to close stops where the parsing algorithm's
      does, at an element in its special category, other than `address`,
      `div` and `p`, which it steps over, and other than the two names the
      algorithm calls special but current browsers do not.  It reads the
      output: an ordinary element the policy dropped or renamed, and a table
      already closed to put content in front of it, bound nothing a browser
      reading that output can see.  A dropped `select`, `option` or
      `optgroup` still bounds the synthetic list context it determines, and
      an emitted foreign root still bounds the walk when crossing it would
      reinterpret foreign text as HTML raw text.  An item written inside a
      heading, a form or a template still nests as a browser nests it; one
      written after a table that was closed for it does not, since the output
      no longer says there is a table.
    * The elements queued for reconstruction keep at most three of a name,
      as a browser's list of active formatting elements does through its
      Noah's Ark clause.  Without that bound one list item after another
      closing over the same open formatting element grew the output by a
      level each time, turning 70 KB of `<li><b>` into 17 MB.
    * A formatting element is reconstructed only where it needs no wrapper
      implied under the container, so one left over after a list's items
      closed no longer comes out as the list's own child.  It is not
      reconstructed inside an element whose content is read as text in the
      output either, such as `textarea` or `style`, where its tags would
      have come out as that element's text: a browser inserts those
      elements beside the formatting and reconstructs it for the text after
      them, and so does this (#492, item 8).
    * At a nesting limit, formatting that cannot be emitted remains a
      logical reconstruction entry, so raising and lowering the limit later
      sees the same depth.  A sibling list item created by the new item-start
      walk may still emit a required nested item when the physical output has
      room, keeping that limited output a fixed point.
    * A second form start that the output parser ignores at an SVG or MathML
      integration point no longer leaves a logical form inside dropped table
      structure, so text following that table is retained (#492, item 7).
    * List and option output contexts left by dropped wrappers now remain
      stable: later content does not enter an inferred list or an earlier
      item, browser-ignored inferred items are not serialized, and an
      `option` below a dropped nested `select` closes its output sibling
      (#494, #499).
    * Text following bare table parts from a dropped or renamed table now
      keeps a stable serialized position across sanitization passes while
      respecting the inherited text-policy gate.
    * Text-policy gates now follow the browser's output context when table
      parts are serialized without a physical table and when an `input`,
      `keygen`, `textarea` or nested `select` exits an HTML `select`.  Text
      that reparses directly in an ancestor where the policy disallows it is
      removed, while text inside a retained descendant or a physical table
      keeps that descendant's rule.
    * A form inserted and immediately popped from a table implied for an
      orphan table part now keeps its logical text-policy context after that
      table is closed for foster-parented content.  Text a browser reads in
      the still-open input form therefore continues to obey
      `disallowTextIn("form")` until an effective form end, while retained
      descendants, template contents and text beside a real input table keep
      their own rules (#492, item 3).
    * A caption, column group or `col` under a `template` the policy dropped
      or renamed is judged in the output, where the template stood, and gets
      its table there, instead of coming out as an orphan part that a
      browser drops and the next pass wraps.  `Sanitizers.TABLES` emits on
      the first pass what it emitted on the second for those shapes, and a
      policy that drops the part itself, or disallows text in the template,
      gets what it gets for the same part without the template.  A part
      under a template inside an open table keeps the shape it had: the
      template still bounds table scope, which five other scans read the
      same way (#492, item 2).
    * An `option` or `optgroup` under any element but a `select`, `optgroup`
      or `option` now gets its `select`, and a list item under any element
      but a list its list, whatever the container's name (a list the policy
      dropped still stands for its item, as before).  The containment
      metadata read a container whose index lay past the end of the wrapper's
      set of allowed containers, such as `span`, `td`, `th` or `ul` for an
      option and `var` for a list item, as one of them, so an option in a
      dropped table cell came out bare and the next pass wrapped it.  A
      `template` holds an option directly, as a browser's does, and one the
      policy dropped or renamed is judged where it stood in the output, so
      its option gets its select there.  With the table kept and only the
      cell or template dropped, the select is pushed out of the table as a
      browser foster-parents one written in a row, instead of being emitted
      inside the row and moved out by the next pass (#492, item 9).
    * Text and SVG or MathML children inside a foreign root no longer get the
      list item the tag balancer implies for a list's content, which landed
      inside the root and, being a breakout name, made a browser pop the root
      and read an SVG `textarea` or `a` beside it as HTML.  Content a browser
      inserts into a foreign node, or into an integration point inside it, is
      now neither wrapped nor closed for by the HTML elements below the root,
      and a policy judges an element the output parser inserts as SVG or
      MathML as one, so text in a foreign `tbody` or `tr` stays as it does in
      any other foreign element unless `disallowTextIn` names it; `style` and
      the other literal-content names keep their bar.  A table part whose
      output would be foreign, under an integration point the policy dropped,
      is forwarded as that foreign element rather than given an HTML table
      that would break out of the root, and an `option` or `optgroup` that is
      an SVG or MathML element gets no `select` (#492, item 1).
    * Content a `select` cannot hold, such as bare text or an SVG or MathML
      root with text inside it, no longer grows a list level on every
      sanitization.  The tag balancer's containment metadata answers such
      content with a list item so that it nests inside the select, as a
      browser nests the text; that item is now kept on the balancer's own
      stack and never emitted, since a policy that allowed `li` serialized
      it, the next pass wrapped it in a `ul`, and so on without bound, and the
      emitted item hid the select from its own end tag, so text after
      `</select>` landed inside it.  The item also no longer counts toward
      the nesting limit, and a policy that does not allow `li` no longer
      reports one to `HtmlChangeListener.discardedTag` for such content
      (#492, item 5).
    * Fix balancing of a form start tag directly in table structure so that it
      does not contain following text or rows (#484).  The tag balancer now
      closes the elements popped by an SVG or MathML end tag by identity rather
      than by local name, so an element dropped at the nesting limit or already
      closed by the policy cannot make that end tag close an older element of
      the same name.  Elements outside its containment metadata, such as
      custom elements and foreign names, are balanced against what was
      forwarded: what was opened inside one closes before it, a stray end tag
      closes nothing, and formatting closed that way resumes as a browser
      reconstructs it.  They are indexed by name, so an end tag finds the one
      it closes in constant time however many are open, and a receiver with no
      policy to ask counts them toward its nesting limit, which it did not
      bound before.  Text that a browser foster-parents out of a table
      whose parts the policy dropped is kept beside the table rather than
      dropped.
    * The tag balancer reports a `form` start tag it ignores because the
      browser's form element pointer is already set, which therefore never
      reaches the policy, to `HtmlChangeListener.discardedTag`, as it already
      did for a tag dropped at the nesting limit (#484).  Each such report
      now names the tag in canonical form, which is the name the policy is
      asked about and the name a tag the policy drops is reported under.  A
      name a pre-processor had recased used to be reported as written by
      some of those drops and in canonical form by others (#491).
    * `TagBalancingHtmlStreamEventReceiver.setNestingLimit` documents the
      `IllegalStateException` it throws when elements are already open deeper
      than the new limit, and the exception now says so.  A receiver with no
      policy below counts the elements outside its containment metadata that
      it has forwarded, such as custom elements, toward that depth (#491).
    * A nested element inside one renamed to a literal-content element no
      longer opens its own text gate.  Its text now follows the outer element's
      gate, so it cannot reach `style` or similar content where text was not
      allowed (#482).
    * Docs: Add focused README files for each Maven module and an index for
      supporting documentation, including safe build and regeneration steps.
    * Table parts inside cell content now return to the existing table, and a
      row after a column closes the column group before continuing the table.
      When an orphan table part needs an implied table, that table closes a
      containing paragraph before opening.  A template end tag closes table
      structure inside the template and keeps its formatting from resuming
      outside the template (#483).
    * Elements written at the configured nesting limit now receive their end
      tags when they close explicitly, implicitly, or with an ancestor.  The
      previous close checks were one level too strict and could leave the
      sanitized output unbalanced.  Close decisions for stacked elements also
      continue to match what was written if the limit changes mid-document
      (#485).
    * Content that cannot go inside a table, such as a `div` between its
      rows, no longer stays open until the end of the document, taking the
      rows and everything after the table with it (#342).  A browser puts
      such content in front of the table and keeps the table open, so that
      the next row pops the content and carries on in the same table.  The
      tag balancer now keeps the table, and any row group and row, on its
      stack while closing them in the output, closes the content when a part
      of the table arrives, and writes the table again for that part.  The
      output cannot put anything in front of a tag already written, so the
      table is written twice, once empty and once with the later rows, and
      text pushed out of a table follows it rather than preceding it as in a
      browser; a browser reads the rest as it reads the input.  Such content
      is judged by the element that holds the table, which is where a
      browser puts it: that element closes if it cannot hold the content,
      and supplies the elements a browser would imply around it, such as the
      `select` around an `option`.  A link is no longer written again around
      or inside another link, with or without a table involved, since a
      browser's parse unnests links and the output would read back as a
      different tree.  Table-part names in SVG and MathML stay in foreign
      content, including across stray end tags, while names at HTML integration
      points still return to the table.  Implied table structure observes the
      nesting limit.  If an element policy drops the table written again for
      later rows, or renames it, the synthetic replacement and its row
      structure are suppressed while allowed cell text survives.
    * What `HtmlStreamRenderer` leaves out now reaches an `HtmlChangeListener`
      as well as the renderer's bad-HTML handler: a start tag whose name is
      not one HTML allows, which an `ElementPolicy` can produce by renaming,
      is reported as a discarded tag, as is a tag arriving inside literal
      content the renderer is writing; an attribute whose name is not one
      HTML allows is reported as a discarded attribute, with its value.  The
      policy had emitted each, so the listener used to hear nothing of them
      (#469).
    * An element an `ElementPolicy` renames is judged for text by the name
      the author wrote, which is the name `allowElements`, `allowTextIn` and
      `disallowTextIn` take, so `span` renamed to `div` keeps its text
      whether or not `div` is allowed in its own right (#445).  A rename
      into an element whose content a browser reads literally, such as
      `style`, still needs `allowTextIn` on that name.  A void element
      renamed to one that is not, such as `br` to `span`, is closed at once
      rather than left open until its parent closes, which also kept the
      renamed elements from nesting past the balancer's limit (#450).  An
      element renamed to a void one no longer lets its close tag end an outer
      element of the same name.
    * Ordinary script and style text survives the filter on kept
      literal-content elements.  A tag now needs a well-formed name -- an
      ASCII letter and then letters, digits, `-`, `_`, `:` or `.` -- so
      `if (a < b) { x(); } if (c > d) { y(); }` and
      `for(i=0;i<n;i++){a[i]=b>c;}` keep the text between the brackets that
      used to be read as a tag and removed.  Anything a browser would read as
      a tag only where it parses markup stays, which the text of a kept
      literal-content element never reaches; a name that a character the
      renderer elides would otherwise hide, as in `</noscript` NUL `>`, is
      still recognised and removed.  Issue #470.
    * The filter keeps no record per tag, so a chunk of literal text full of
      tags no longer costs a multiple of its own size in heap: input that used
      to sanitize in 160 MB and needed 256 MB after the filter was reworked
      now needs less than it ever did.  A start tag is paired with its end tag
      from a bounded note of the start tags not yet matched, names are
      compared where they lie instead of being copied and split with a regular
      expression, and the ranges removed are recorded only while a listener is
      attached.  Issue #473.
    * Removing a tag from literal text no longer leaves what is on either side
      of it able to open a tag.  `<style><b<svg> onmouseover=1>` emitted
      `<b onmouseover=1>`, turning text that followed a tag into a tag with a
      live handler, and `<style></<b>noscript>` emitted `</noscript>`, which
      the renderer then refused but which reached a receiver handed to
      `PolicyFactory.apply` as written.  The `<` of anything a removal, or the
      element's own end tag, would finish into a tag now goes, while a `<` that
      opens no tag, as in `<3` or `< b`, stays.
    * Removing a tag from literal text no longer joins the text on either side
      of it into a `<!--` or `-->` that the input did not hold, and a start
      tag dropped together with its content no longer takes an enclosed `-->`
      with it.  Either one left the element's comment delimiters unbalanced,
      which cost the whole content: `<style>a{}-<b>->b{}</style>` and
      `<script><!-- if (a > 0) { <b> } --> </b> f();</script>` came out empty.
      Issue #475.
    * The filter now runs exactly where the receiver writes text as it stands.
      Inside `svg` and `math` a browser parses the content of every element as
      markup, and `HtmlStreamRenderer` escapes it there, so the tags in the
      text of a `style` or `script` element in foreign content are kept and
      escaped rather than stripped.  A receiver handed to
      `PolicyFactory.apply` does not rename `xmp`, `listing` and `plaintext`
      to `pre` as the renderer does, and so used to receive the text of those
      elements with its tags intact, a `</noscript>` among them; the text of
      every element the lexer reads as raw text is now filtered for any
      receiver but the library's own renderer.  Issue #474.
    * The filter on text kept inside `style`, `script`, `iframe` and other
      literal-content elements now examines a possible tag prefix before
      looking for its closing `>`.  A long run of `<` characters before one
      `>` made it repeatedly scan and copy the same suffix, taking quadratic
      time.  Removing a tag now also removes every immediately preceding `<`,
      rather than letting `<<<b>img` turn into `<img`.  Issue #476.
    * Nested-link balancing now uses the elements that survived policy when
      looking for the nearest formatting marker.  If a `td`, `th`, `caption`,
      `template`, `applet`, `marquee` or `object` was dropped or renamed to a
      non-marker, it no longer protects an outer link from a later link in the
      output, so the sanitized HTML parses back to the structure the sanitizer
      emitted.
      Issue #476.
    * `HtmlChangeListener.discardedAttribute` now reports the rejected value
      when it precedes a surviving attribute with the same name.  The output
      comparison used to account for the first input name regardless of which
      copy the attribute policy rejected, so the listener could receive the
      safe surviving URL instead of the rejected `javascript:` URL.  Issue
      #476.
    * Two more ways past the filter on kept `style`, `script` and `iframe`
      text are closed.  A `<` that opened no tag carried everything up to
      the next `>` through as text, and that `>` could belong to an end tag
      inside the span, so `<</noscript>` and `< </noscript>` kept the
      breakout that a bare `</noscript>` lost; the original CVE-2025-66021
      fix had the same hole.  And a `<` left dangling at the end of a chunk
      could be completed by the next chunk, or by the sanitizer's own end
      tag, into a live tag.  The scan now resumes right after a `<` that
      opens no tag, a dangling `<` goes unless whitespace follows it, and
      `HtmlStreamRenderer` refuses literal content holding an end tag of
      `noscript`, `noframes` or `noembed` whatever policy produced it.
    * Text kept inside a `style`, `script` or `iframe` element, or any other
      element whose content the renderer emits unescaped, now has every tag
      removed, end tags included, instead of only the tags of elements the
      policy does not allow.  An allowed element's start tag was copied
      through with its attributes unvetted, and an end tag was kept when its
      element was allowed, so
      `<noscript><style></noscript><img src=x onerror=alert(1)></style></noscript>`
      came out unchanged under a policy allowing `noscript`, `style` with
      text and `img`.  A browser with scripting on reads `noscript` as raw
      text up to that inner `</noscript>` and then runs the handler; the
      same holds for `noframes` and `noembed` with or without scripting.  The
      filter also keeps the text after a start tag with no matching end tag,
      which it used to discard to the end of the chunk, and keeps a `<` that
      opens no tag.
    * The IE-only `comment` element is no longer read as raw text.  No
      current browser reads it so, and its content was emitted unescaped, so
      under a policy allowing `comment` with text a tag inside it reached
      the browser unvetted.  Its content is now parsed, vetted and escaped
      like any other element's.
    * Two tokenizer differences from browsers are gone.  A tag that the
      input ends inside, such as `x<p ` or `<p class=">y</p>`, is dropped
      whole, as a browser drops it, instead of being opened with the
      attributes read so far; the text before it stands.  And `</` followed
      by anything but a letter is a bogus comment running to the next `>`,
      so `<p></>z` gives `<p>z</p>` and `</"<p>y</p>` swallows the `<p>`, as
      in a browser; `</` at the end of input is text.  Literal content such
      as script and style text is unaffected.  Issue #410.
    * A link inside a table cell, caption or template element, or an applet,
      marquee or object, no longer ends a link open outside that element.
      Browsers clear their active formatting elements to a marker on
      entering those, so `<a><table><tr><td><a>` nests, as it does in the
      DOM; the tag balancer used to close back to the outer link, taking the
      inner table's cell, row and table with it, so a nested table's later
      rows landed in the outer table.  A second link with no such element
      between still ends the first, as in a browser.  Issue #333.
    * `HtmlChangeListener.discardedAttributes` now also reports the
      attributes rejected from an element the policy allowed when that
      rejection is what left the element attribute-less and so skipped, as
      `a`, `font`, `img`, `input` and `span` are by default.  The listener
      used to hear only that the element was discarded, so a rejected
      `javascript:` `href` on a link reached an intrusion detection system as
      a dropped `a` and nothing more.  Attributes on an element the policy
      does not allow are still covered by `discardedTag` alone.  Issue #447.
    * `HtmlChangeListener.discardedAttribute`, a new default method, follows
      each `discardedAttributes` report with one call per dropped attribute
      carrying the value it had in the input, so a listener can see the URL
      or handler that was rejected.  Listeners that do not override it are
      unaffected.  Issue #243.
    * `HtmlChangeListener.discardedText`, a new default method, reports the
      content of a kept `script` or `style` element that the renderer dropped
      because it could not be emitted safely, such as a `-->` with no comment
      open.  Such drops were invisible to the listener.  The report comes
      from `HtmlStreamRenderer`, which `PolicyFactory.sanitize` uses; a
      sanitizer built with `PolicyFactory.apply` on another receiver cannot
      report this renderer-side loss.  Issue #155.
    * `HtmlChangeListener.discardedText` now also reports tag-like ranges the
      policy removes from the text of a kept `script`, `style`, `iframe` or
      other literal-content element.  Such ranges arrive from the lexer as
      text rather than tag events, so an injection attempt like
      `<style><img onerror=alert(1)></style>` was removed silently instead of
      reaching an intrusion-detection listener.  Issue #468.
    * `HtmlPolicyBuilder.allowOnlyRelativeUrls()` now provides an explicit
      relative-only URL policy.  It allows URLs with neither a protocol nor
      an authority, but rejects absolute URLs and protocol-relative URLs such
      as `//example.org/`, including equivalent slash and backslash spellings
      that browsers resolve to an authority.  Unlike the default guard on a
      builder that never called `allowUrlProtocols`, this restriction
      intersects with every protocol allowlist and remains relative-only
      through `PolicyFactory.and`, including for `srcset` and `url()` in
      styles.
      Existing `and()` compositions that deliberately relied on a
      protocol-less factory to strip absolute URLs allowed by another factory
      should call `allowOnlyRelativeUrls()` on the restrictive builder before
      upgrading; without it, the change for issue #204 may widen those
      compositions to the protocols the other factory allows.  Issue #453.
    * `FilterUrlByProtocolAttributePolicy`, and so the protocol guard on every
      builder that did not allow both `http` and `https`, now rejects
      `/\`, `\/`, and `\\` at the start of a URL as it already rejected
      `//`.  Browsers resolving against an `http:` or `https:` page treat a
      backslash as a slash, so `\\example.org/` names the same authority
      as `//example.org/`.  Policies that allow both web protocols keep
      accepting these values, as they accept `//example.org/`.  Issue #453.
    * The context tracker behind self-closing SVG and MathML tags now follows
      the HTML start- and end-tag rules that can change the open-element
      stack inside an integration point, including p, list, heading, button,
      form, formatting, select and option rules.  It also tracks the form
      pointer and inherited table or cell mode, and uses the current parser's
      element categories rather than legacy void-element classifications.
      When an outcome still depends on untracked table or template state or
      on the active formatting list, it fails closed so only `<svg/>` and
      `<math/>` close themselves.  Well-formed select and empty-table HTML
      islands no longer make later SVG unnecessarily use that fallback.
      Issue #461.
    * The same tracker now closes p for `xmp`, honors only the first of
      duplicate `type` attributes on `input`, fails closed for `table` after
      an open p (whose fate depends on quirks mode) and for `search` (which
      the specification and Chrome categorize differently), and follows
      untracked cells, captions, sections and nested tables so that a
      mismatched cell or section end tag is ignored as browsers ignore it.
      Well-formed nested tables and captions no longer make later SVG use
      the fallback.  Issue #461.
    * The same tracker now also fails closed when a walk reaches an open
      `dialog`, which the specification and Chrome categorize differently in
      the special category, exactly as it already did for `search`.  Without
      this a later self-closing `<object/>` was honored, exposing text a
      spec-compliant parser keeps inside the HTML `object`.  Issue #461.
    * Self-closing SVG and MathML handling now follows the browser's current
      tree-construction context through HTML integration points, foreign
      content breakout tags, mismatched foreign end tags, and the end tags
      of HTML elements enclosing the foreign content.  A slash after
      an equals sign remains part of an unquoted attribute value, and a
      self-closing foreign element named `<title>`, `<style>`, `<textarea>`,
      or another HTML literal-content element closes without consuming the
      markup that follows it.  Issue #457.
    * Self-closing tags inside `<svg>` and `<math>` now close.  Browsers
      honor the self-closing flag on a start tag in foreign content, so
      `<path d="..."/>` is a complete, empty element there, and on `<svg/>`
      and `<math/>` themselves.  The sanitizer discarded the flag, so each
      self-closing `<path/>` nested inside the one before it and the end of
      the SVG closed them all at once:
      `<svg><path d="M0 0"/><path d="M1 1"/></svg>` came out as
      `<svg><path d="M0 0"><path d="M1 1"></path></path></svg>`, and now
      comes out as `<svg><path d="M0 0"></path><path d="M1 1"></path></svg>`.
      A policy sees such a tag as an open tag followed at once by its close
      tag.  Nothing changes in HTML content, where the flag means nothing on
      a non-void element, nor for the tags that break out of foreign
      content, such as `<div/>` or `<p/>` inside `<svg>`, which browsers
      process as HTML.  Issue #122.
    * `PolicyFactory.and` no longer lets a factory that allowed no URL
      protocol veto the protocols the other factory allowed.  A builder that
      never called `allowUrlProtocols` guards its URL attributes with a
      default that rejects every absolute URL, and `and()` joined that
      default in as though it were a policy, so `noProtocols.and(httpLinks)`
      dropped every `http:` link that `httpLinks` allowed, in either order.
      `Sanitizers.LINKS.and(f)` suffered the same way whenever `f` mentioned
      `href` without allowing a protocol, which is how a factory that only
      meant to restrict `href` to a pattern silently dropped every absolute
      link.  The default now yields to the other factory's allowlist.  Two
      allowlists still intersect, as `and()` documents, so
      `httpsOnly.and(Sanitizers.LINKS)` still allows only `https:`, and the
      default never yields to a policy attached with `matching`, so a
      builder that allowed no protocol still rejects every absolute URL on
      its own.  This holds for `srcset`, and for `url()` in `style` between
      factories that both allowed URLs in styles, as well as for `href` and
      `src`, and the same factories combined in any grouping allow the same
      URLs.  One consequence to know about: the
      protocol guard now runs after the policies an author attached with
      `matching`, as the `style` guard already did, rather than before them.
      So a `matching` policy on a URL attribute sees the value as written,
      before the guard trims surrounding whitespace and percent-encodes
      parentheses and control characters, and a policy that rewrites a URL
      can no longer hand the output a protocol the builder did not allow.
      A composition that relied on the old behavior to keep another
      factory's links relative should call `allowOnlyRelativeUrls()` on the
      restrictive builder; see the entry for issue #453 above.
      Issue #204.
    * The javadoc for `matching`, `allowUrlProtocols` and `allowUrlsInStyles`
      now says where the URL protocol guard runs: after the policies an
      author attaches, which see the value as written and can be handed a
      protocol the builder never allowed.  A policy that rewrites a URL into
      another, such as a redirector, should vet the protocol itself, and the
      javadoc shows how with `FilterUrlByProtocolAttributePolicy`.  The
      `allowUrlsInStyles` javadoc had the order backwards, and said the
      policy was never consulted without `allowUrlProtocols` when it always
      was.  Issue #454.
    * Text inside a dropped element is now gated by every element enclosing
      it, not by the last tag the policy saw.  The policy kept one flag for
      whether text may be emitted and set it from each open tag alone, so a
      dropped tag inside `<noscript>`, `<object>` or any other element whose
      content is never shown reset the gate and let the content through:
      `<noscript><b>text</b></noscript>` came out as `text`, and
      `<div><object><b>x</b>y</object>z</div>` as `<div>xyz</div>`.  The
      same slip defeated `disallowTextIn`: with text disallowed in
      `<template>`, `<template><p>x</p></template>` kept `x` whenever `<p>`
      was not allowed.  Text now belongs to the nearest enclosing element the
      policy kept, and a dropped element in between suppresses it only when
      its content is never shown or text in it is disallowed.  Two
      consequences of that rule are worth knowing.  Text that follows a kept
      child inside such an element stays suppressed:
      `<noscript>a<p>b</p>c</noscript>` gives `<p>b</p>`, where `c` used to
      leak.  And text inside a dropped child of a kept element that cannot
      hold text itself is dropped rather than written straight into that
      element: `<tr><td>cell</td></tr>` with `td` not allowed gives an empty
      row, not `<tr>cell</tr>`.  Not an XSS -- the text was escaped -- but
      content the policy said to suppress was shown.  The gate now costs
      constant time per tag.  The close-tag path used to re-scan the open
      elements, as did the check for text inside a kept `<style>` or
      `<script>`, and both were quadratic on a long run of unknown tags,
      which the balancer forwards without counting them toward its nesting
      limit; a test pins that 200,000 of them finish in linear time.
      Closes #444.
    * `disallowTextIn(x)` now applies to `x` as the author wrote it, whether
      the policy keeps it, renames it or drops it, rather than only when it
      keeps it under its own name.  The builder discarded the disallowed
      names when it compiled, so `disallowElements("template")` together
      with `disallowTextIn("template")` still emitted the template's text as
      bare text, and a policy that renamed `span` to `div` ignored
      `disallowTextIn("span")` unless the span happened to be dropped.  The
      names now travel through `PolicyFactory`, and `and()` keeps them
      unless the other factory allows text in that element -- the same union
      of grants it applies to everything else.  `disallowElements(x)` no
      longer records `x` as a text container, since a rejected element
      grants nothing; it used to, and under `and()` that record would have
      cancelled the other factory's `disallowTextIn(x)`.  The tag balancer,
      which drops a start tag past the 256-deep nesting limit before the
      policy sees it, now asks the policy whether that element's text is
      suppressed instead of consulting only its fixed list, so
      `disallowTextIn` holds past the limit too.  This also reaches an
      allowed element dropped for having no attributes, such as a bare
      `<span>` with `disallowTextIn("span")`.  Text inside a nested element
      that survives the policy is that element's, and still shows; this is
      not a way to drop an element with all of its content.  Closes #194.
    * `HtmlChangeReporter` no longer reports an element that an
      `ElementPolicy` renamed as a discarded tag.  It decided whether a tag
      survived by comparing the output element name with the input one, so a
      rename never matched: the listener heard `discardedTag` for an element
      that was kept, and, since attribute reports are suppressed for a
      discarded tag, never heard about the attributes the policy dropped from
      it.  It now judges survival by whether the policy opened a tag at all.
      Reports still carry the input element name.  Closes #435.
    * `<template>` keeps its children.  The browser probe that generates the
      element tables cannot see into `template.content`, so the tables said a
      template could hold nothing, and the tag balancer hoisted every child
      out to be its sibling: `<template><b>x</b></template>` came out as
      `<template></template><b>x</b>`.  A template now takes flow content and
      table parts, as the "in template" insertion mode does, and
      `disallowTextIn("template")` -- the documented way to keep template
      text out of the output -- has a template to apply to.  Table parts
      directly inside a template still get the implied `<table><tbody>` they
      get anywhere else.  Closes #113.
    * `PolicyFactory` no longer keeps the `HtmlPolicyBuilder` that built it
      alive.  The value policies behind `matching(Pattern)`,
      `matching(Predicate)` and `matching(ignoreCase, values)` were anonymous
      classes, and each captured the `AttributeBuilder` and through it the
      whole builder, so a factory held in a `static final` -- the usual way
      to hold one -- pinned the builder and its intermediate maps for the
      life of the JVM.  They are now lambdas that capture only the pattern,
      predicate or value set.  A test walks the object graph under a factory
      and fails naming the field if any builder is reachable.  Closes #441.
    * **Breaking:** the `org.owasp.html.examples` package no longer ships in
      the jar.  `EbayPolicyExample`, `SlashdotPolicyExample` and
      `UrlTextExample` move to a new `examples` module that is built and
      tested with everything else but never published.  They were
      illustrations of how to build a policy, never API.

      This breaks any code that imported them, whether off the classpath or
      through the module path: the jar declares only an
      `Automatic-Module-Name`, and an automatic module exports every package
      it contains, so `requires owasp.java.html.sanitizer` reached them too.
      OSGi consumers are the exception -- the bundle manifest exports only
      `org.owasp.html`, so the package was already unreachable there.  The
      classes also leave the published `-sources.jar`.  Anyone who was
      importing one should copy it into their own source -- it is a handful
      of builder calls, meant to be edited rather than depended on.

      A build check now fails if anything reappears under
      `target/classes/org/owasp/html/examples`.  Closes #180.
    * CSS: the cap on the length of a `url(...)` in a style attribute rises
      from 1024 to 2048 and is now a named, documented constant rather than a
      literal buried in `StylingPolicy`.  Over the limit, the URL and the
      property holding it are dropped silently.  The cap is CSS-only by
      design -- `href` and `src` are not length limited -- and 1024 predates
      the widespread use of `data:` URLs for images, which is what made it
      visible.  Requested in #187 by sapio-dwelch and ioleo; 2048 is the
      figure mikesamuel suggested in that thread.
    * Docs: `disallowAttributes(...)` now says that a `matching(...)` call on
      the builder it returns has no effect -- it already rejects every value,
      and joining a narrower policy onto one that rejects everything cannot
      widen it -- and shows the inverted `allowAttributes` that rejects only
      some values, which also composes through `PolicyFactory.and`.  Two tests
      pin both behaviours.  Reported in #292 by subbudvk.
    * Attributes: an attribute whose name matched an **earlier attribute's
      value** on the same tag was silently dropped as a duplicate.  The
      duplicate scan walks a flat list of alternating names and values but
      stepped through it one slot at a time, so it compared names against
      values as well as against names.  `<img style="color:red" alt="src"
      src="...">` lost its `src`.  It only ever dropped attributes, never
      kept one it should have removed, so no policy was widened.  Closes #433.
    * `HtmlChangeListener`: attributes dropped because their name was
      already used on the tag are now reported to `discardedAttributes`.
      HTML forbids repeating an attribute name, so the sanitizer keeps the
      first and drops the rest, but `HtmlChangeReporter` tracked the names it
      was waiting to see in the output in a set, so the surviving copy
      accounted for all of them and the drops went unreported.  Given
      `<a href="https://example.org/" HREF="javascript:alert(1)">` a listener
      now hears about the discarded `href` instead of nothing.  The report is
      still a diff against what the policy emitted rather than a prediction
      from the input, so a policy that keeps both copies is not reported as
      having dropped one.  Two consequences worth noting for listeners that
      count: a name now appears in `discardedAttributes` once per discarded
      copy, where repeats used to collapse to a single entry, and the names
      arrive in the order they appeared on the tag.  Reported in #94 by
      lillesand.
    * CSS: `CssSchema.toAttributePolicy()` and
      `toAttributePolicy(Function<String, String> urlRewriter)` turn a schema
      into an `AttributePolicy`, so a policy can allow different CSS
      properties on different elements -- `color` on `span`, `width` on
      `table` -- which the global `allowStyling(CssSchema)` cannot express.
      Such a policy is **not** wired to `allowUrlsInStyles` /
      `allowUrlProtocols`, since that wiring lives in the `style` attribute
      guard and cannot see a policy handed to `matching`: the no-arg variant
      therefore drops every `url(...)` value, and the rewriter variant puts
      URL vetting entirely on the caller.  Joining one of these with a global
      `allowStyling` takes the union of the schemas but runs both URL
      rewriters in turn, so a per-element policy that drops URLs is never
      widened by a permissive global one, and a rewriter is never handed the
      null that means the URL before it was dropped.  Requested in #131 by ggrandes and EugenMayer;
      an alternative to PR #339 that keeps `StylingPolicy` internal.
      Closes #381.
    * CSS: joining two styling policies -- which `PolicyFactory.and` can do
      when both factories allow styling -- now runs both URL policies instead
      of keeping whichever of the two the join happened to visit first.  This
      is what `and` documents ("intersects policies where they overlap"), and
      it is the stricter of the two, so a combined factory can only drop URLs
      it used to allow, never the reverse.
    * CSS: the CSS-wide keywords -- `inherit`, `initial`, `revert`,
      `revert-layer` and `unset` -- are now accepted on **every** property,
      not just the handful whose literal sets happened to name `inherit`.
      They are valid on any property per CSS Cascade, and only ever reset a
      property to a value the cascade already chose, so `color: revert` and
      `font-size: unset` now survive sanitizing instead of being dropped.
      Schemas for function arguments are deliberately excluded: `initial` is
      a value for `color`, not for a channel of `rgb(...)`.  This widens what
      round-trips, not what can execute.  Follow-up to PR #335; reported by
      EugenMayer.
    * Examples: `EbayPolicyExample` and `SlashdotPolicyExample` gain a
      `run(Reader, Appendable)` method that does the sanitizing; `main` now
      handles only the command line and delegates to it.  Purely additive;
      command-line behaviour is unchanged.  The example classes also drop out
      of the published javadoc, as the exclusion pattern always intended.
    * Tests: the suite now runs on JUnit Jupiter (JUnit 5.14) instead of the
      JUnit 3 `TestCase` style.  This affects only contributors: `./mvnw
      verify` works as before, a failing fuzz test now prints the exact
      `-Djunit.seed=<seed>` that replays it (a malformed seed is rejected
      instead of silently ignored), builder tests fail on renderer errors
      that were previously swallowed, and the nested-anchor tag balancing
      case that was hidden behind a `failingtest` prefix now runs and passes.
      Based on PR #374 by strangelookingnerd.
    * Licensing: the BSD arm of the dual license is **BSD 2-Clause**, and the
      whole repository now says so consistently.  `COPYING` had offered
      "Apache-2.0 or BSD 3-Clause" since 2014 while printing BSD 2-Clause text
      beneath it (issues #271, #288), and every source header carried the
      3-Clause form.  Headers are normalized to 2-Clause and every source file
      now carries `SPDX-License-Identifier: Apache-2.0 OR BSD-2-Clause`.
      This only widens the grant -- the 2-Clause text has been the published
      offer for over a decade -- so no action is required of existing users.
      Two AntiSamy-derived test files remain BSD 3-Clause and are now listed
      as third-party code in `COPYING`.
    * Fix: `java8-shim` and `java10-shim` are now bundled inside the main JAR,
      resolving the JPMS split-package error on the module path. The shim
      artifacts are no longer published separately. If you added an explicit
      dependency on `java8-shim` or `java10-shim` as a workaround, remove it.
    * The jar is now an explicit JPMS module, `owasp.java.html.sanitizer`,
      rather than an automatic one.  A module descriptor compiled for Java 9
      ships at `META-INF/versions/9/module-info.class` and the manifest is
      marked `Multi-Release: true`, so Java 9 and later read it while Java 8,
      which never looks there, is unaffected.  The module name is the one
      the jar already had, so `requires owasp.java.html.sanitizer` keeps
      working; what changes is what it reaches.  The module exports
      `org.owasp.html` and nothing else, so the bundled `org.owasp.shim`
      package, which an automatic module exported along with everything
      else, is now encapsulated.  The JSR 305 annotations on the API are a
      `requires static jsr305`, so nothing new is needed on the module
      path.  The build compiles and runs a small consumer module against
      the packaged jar on every JDK in the CI matrix and fails if the jar
      resolves as an automatic module, exports more than `org.owasp.html`,
      or lets another module reach the shim.  Closes #389.
    * HTML: Follow the WHATWG tokenizer for degenerate comments. `<!>`,
      `<!-->`, `<!--->` and `<!->` are complete empty comments, and `--!>`
      closes a comment even when only dashes precede it (`<!----!>`),
      matching browser behaviour instead of swallowing the content that
      followed (issue #258).  Conversely, only a contiguous `-->` or `--!>`
      closes a comment: `<!-- a -x->` no longer ends it early.
    * HTML: A quote inside a tag starts a quoted attribute value only when it
      directly follows an attribute name and `=`, as in the WHATWG tokenizer.
      Anywhere else it is an ordinary character of an attribute name, so
      `<p class="test" "="">bar</p> <p>baz</p>` now keeps `bar` and `baz`
      instead of pairing the stray quote with the next one and swallowing the
      rest of the document (issue #189).
    * HTML: Sanitized output no longer contains code points that HTML
      forbids (issue #223, from PR #225 by Simon Greatrix).  The 66 Unicode
      noncharacters, U+007F and the C1 controls U+0080..U+009F are removed
      from text and attribute values, as the C0 controls already were,
      instead of being passed through raw or written as `&#x5fffe;`-style
      references, which browsers treat as parse errors.  CR and CRLF in
      text and attribute values are normalized to LF as the HTML input
      stream preprocessor does, so rendering is unchanged but the output
      never contains a raw carriage return.  Characters whose compatibility
      decomposition contains ASCII punctuation, such as U+FE64 SMALL
      LESS-THAN SIGN, are written as numeric references so that a later
      normalization of the output cannot produce an HTML special character;
      everything from U+FE60 up is still written as a reference, as before.
      Stripping happens after character references are decoded, so a
      forbidden code point can neither hide a `javascript:` protocol from a
      URL policy nor turn `&l?t;` into `&lt;`.  The February 2018 iOS
      "query of death" workaround, which dropped U+200C before some
      Devanagari, Bengali and Telugu vowels, is removed.
    * HTML: Only the five ASCII whitespace characters separate tokens inside
      a tag, as in the WHATWG tokenizer.  `Character.isWhitespace` also
      accepted U+000B, U+001C..U+001F and Unicode space separators such as
      U+3000, so `<b\u3000onclick=x>` was read as `<b onclick=x>` where a
      browser sees an unknown element named `b\u3000onclick=x`.
    * HTML: Numeric character references in the C1 range, `&#x80;` through
      `&#x9f;`, decode to the Windows-1252 characters that browsers use, so
      `&#x85;` is U+2026 HORIZONTAL ELLIPSIS and `&#x99;` is U+2122 TRADE
      MARK SIGN rather than control characters that are then removed.  The
      five bytes Windows-1252 leaves undefined, 0x81, 0x8D, 0x8F, 0x90 and
      0x9D, remain controls and are removed.
    * HTML: Attribute names may begin with an underscore.
    * HTML: `Sanitizers.TABLES` allows integer `colspan` and `rowspan` on
      `td` and `th`; `Sanitizers.IMAGES` allows `loading="lazy|eager"`.
    * HTML: `Sanitizers.TABLES` allows `headers` on `td` and `th`, limited to a
      space-separated list of ID tokens, and `scope` on `th`, limited to `row`,
      `col`, `rowgroup` and `colgroup` and canonicalized to lower case (PR #326).
    * CSS: A `-` after a unicode-range start that is not followed by hex
      digits, as in `U+a-x` or `U+a-->`, is no longer emitted as part of the
      range token.  It was written to the output and then lexed again as the
      next token, so `U+a-x` normalized to `U+a- -x`, which did not survive a
      second pass through the lexer (issue #245).
    * Build: `.gitattributes` now forces LF line endings on the HTML lexer
      golden files at their current path under `owasp-java-html-sanitizer/`,
      so `HtmlLexerTest` passes on Windows checkouts with `core.autocrlf`
      (also noted in issue #245).
    * CSS: `text-align` accepts `start`, `end`, `justify-all` and `match-parent`.
    * CSS: `calc()` is allowed in `width`, `min-width`, `max-width`, `height`,
      `min-height` and `max-height` (issue #361).  Operands are limited to
      numbers, dimensions and percentages joined by `+`, `-`, `*`, `/` and
      parentheses; anything else inside the call, including `var()`, `attr()`
      and `url()`, is stripped.  Custom schemas built from property names must
      list `calc()` next to the sizing property to accept it, just as `color`
      needs `rgb()`.
    * Build: Dependency version ranges replaced with pinned versions; the
      findbugs `jsr305`/`annotations` pair is replaced by `spotbugs-annotations`.
    * Build: The `empiricism` test harness is no longer published to Maven Central.
    * Build: Pull requests now run the full build matrix.
    * Build: Removed the legacy manual release scaffolding (`RELEASE-checklist.sh`,
      the `aggregate` POM and `scripts/fix_javadoc_links.sh`) together with the
      unused `maven-release-plugin` and `jgitflow` configuration.  Releases are
      cut by the GitHub `Release` workflow.
    * Build: `empiricism/rebuild.sh` regenerates `HtmlElementTablesCanned.java`
      again.  The 2024 Guava removal had turned the generator's array-length
      check into a literal `3`, so it rejected every `explicitClosers` entry.
    * Build: Coveralls coverage reporting is removed.  The plugin had not run
      since the Travis scripts were deleted in 2024, and the repo token that
      was committed with it in 2019 has been revoked.
    * Docs: the `matching(ignoreCase, ...)` overloads say that the allowed
      values must already be lower-case when `ignoreCase` is true.  The
      attribute value is lower-cased before it is looked up but the allowed
      values are used as given, so `matching(true, "Note")` matches nothing.
      It fails closed, and a test pins it.
    * Build: `dependabot.yml` now lists every directory holding a POM, where
      it named two of them.  The `examples` module was not configured, so
      Dependabot read its `${project.version}` dependency on the sanitizer as
      an ancient release and proposed rewriting the root POM's `<version>` to
      `20211018.1` (PR #439, and #383 before it).  A glob would cover modules
      added later, but dependabot-core#12348 reports globbing silently
      matching no manifests, so the directories are listed by hand and a new
      module needs a line.
    * Docs: README examples compile again; Javadoc links point at `latest`.
    * Special thanks to (in lexicographic order):
      Alessandro Ruzzon, corebonts, Daham Chinthana, Domi, hwangjeyeon,
      Martin Jackson, Raibipasha-24, Simon Greatrix, strangelookingnerd,
      subbudvk, Sven Strickroth, yangbongsoo
    * HTML: Inside `<svg>` / `<math>`, the content of raw text elements such
      as `<style>` is escaped rather than emitted verbatim (since 20240325.1),
      but it was escaped without first decoding character references, so
      `&amp;` came out as `&amp;amp;`.  References are now decoded once
      before re-encoding (issue #411).
  * Release 20260313.1
    * Fix: Preserve the order of `rel` attribute values while still
      de-duplicating them.
    * Fix: Invalid nested `<select>` when sanitizing `<optgroup>`.
    * Fix: The shim loader catches `Throwable` rather than `Error` so class
      loaders that throw checked exceptions fall back to the Java 8 shim.
    * Docs: SECURITY.md updated with CVE-2025-66021 details.
    * Special thanks to (in lexicographic order):
      Andres Almiray, Melloware, Shangeeth Rajasekar, strangelookingnerd,
      Sven Strickroth
  * Release 20260102.1
    * Fix: The `owasp-java-html-sanitizer` artifact targets Java 8 again
      ([#369](https://github.com/OWASP/java-html-sanitizer/issues/369)).
    * Docs: Fixed broken examples link.
  * Release 20260101.1
    * Security: Fix [CVE-2025-66021](https://github.com/OWASP/java-html-sanitizer/security/advisories)
      ([#363](https://github.com/OWASP/java-html-sanitizer/issues/363)).
    * Build: Maven wrapper, GitHub Actions release workflow via JReleaser,
      updated Maven configuration.
    * Build: `empiricism` no longer uses Guava; defunct `html-types` removed.
    * Special thanks to (in lexicographic order):
      Andres Almiray, José Pintado, Melloware
  * Release 20240325.1
    * Remove dependency on Guava
    * Raise minimum supported JVM release to 8
    * HTML: Avoid duplicate link `rel` values.
    * HTML: Recognize foreign content syntactic context: `mathml` / `svg`.
    * CSS: Better support for `font-size`, `overflow-wrap`, `word-break`.
    * CSS: Better child combinator parsing.
    * Bug: Fixed out of bounds when mixing global style attribute with others.
    * Special thanks to (in lexicographic order):
      Claudio Weiler, Josh England, Prakhar Maurya, Sven Strickroth, subbudvk
  * Release 20220608.1
    * Fix bugs in CSS tokenization
    * Fix deocding of HTML character references that lack semicolons
      like `&para` in HTML attribute values that affected
      URL query parameters.
  * Release 20211018.2
    * Tweak how we address CVE-2021-42575 to be more tailored and to
      interfere less with `<style>` element content in general.  We
      still advise not allowing attacker controlled `<style>` content.
  * Release 20211018.1
    * Fix [CVE-2021-42575](https://docs.google.com/document/d/11SoX296sMS0XoQiQbpxc5pNxSdbJKDJkm5BDv0zrX50/edit#)
    * Changes rendering of `<style>` elements by wrapping text content
      in HTML comments and CDATA section tags so that even when
      content is not treated as CDATA, it will not be treated as
      active content.
  * Release 20200713.1
    * Do not lower-case SVG/MathML names.
      This shouldn't cause problems since it was hard to write policies for
      SBG, but be aware that SVG's `<textArea>` is now distinct from HTML's `<textarea>`.
  * Release 20200615.1
    * Change `.and` when combining two policies to respect explicit `skipIfEmpty` decisions.
    * HTML entity decoding now follows HTML standard rules about when a semicolon is optional.
      [Fixes #193](https://github.com/OWASP/java-html-sanitizer/issues/193)
    * Fix table formatting [#137](https://github.com/OWASP/java-html-sanitizer/issues/137)
  * Release 20191001.1
    * Package as an OSGI bundle
  * Release 20190610.1
    * Recognize named HTML entities added in the last few years.
  * Release 20190503.1
    * Make Encoding class public so that clients can use HTML text decoder.
    * Fix bug in srcset handling.
  * Release 20190325.1
    * Properly parse `srcset` attribute values to apply URL policy to
      each URL in turn.
    * Update dependency on guava version to 27.1-jre to avoid causing clients
      problems with CVE-2018-10237.  Specify Maven property `guava.version`
      to override.
    * Compatible with JDK 11.
  * Release 20181114.1
    * Compatible with guava > 19 including 21.x.x - 27.x.x
    * Public API now supports custom style creation.
    * Tweaks to handline of [HTML comment like constructs](https://www.w3.org/TR/html5/scripting-1.html#restrictions-for-contents-of-script-elements) in script element bodies.
  * Release 20180219.1
    * Strip ZWNJ from MacOS and iOS [crashing text sequences](https://manishearth.github.io/blog/2018/02/15/picking-apart-the-crashing-ios-string/)
  * Release 20171016.1
    * Allow underscores in attribute names.
  * Release 20170515.1
    * Fixed performance regression in 20170512.1
    * Fixed code layout issue that was breaking j2objc.
  * Release 20170512.1
    * Allow hyphens in font-family names.
    * Rework policy compilation of policies so PolicyFactory.and(...) is
      commutative.
  * Release 20170411.1
    * Get rid of dependency on resource to ease use with j2objc
  * Release 20170408.1
    * Fix some bugs in the tag balancer introduced when we swapped in
      the empirically derived tag metadata.
  * Release 20170329.1
    * Rework how element containment is done to use element metadata
      derived by interrogating browsers.
      See [announcement](https://groups.google.com/forum/#!topic/owasp-java-html-sanitizer-support/KPOEjctiB_A) for more detail.
    * Minor bugfixes
  * Release 20160924.1
    * Allow !important in style attributes when styling is allowed.
  * Release 20160827.1
    * When `target="..."` is present on a link, add `rel="noopener noreferrer"`
      to prevent linked pages from using the JavaScript `window.opener` to
      redirect to phishing pages.
    * No longer depends on an obsolete guava via a transitive dependency and
      the explicit guava dependency is now `<scope>provided</scope>` for
      greater compatibility.
  * Release 20160614.1
    * URLs are allowed in style="..." via HtmlPolicyBuilder.allowUrlsInStyles
  * Release 20160526.1
    * Added support for pre-processors and post-processors so that there
      is no need for clients to do textual search/replace on the
      untrusted input or the trusted output.
  * Release 20160413.1
    * Integrated support for Safe HTML Types and the Fences enforcer to allow
      the sanitizer to produce safe-contract-types.
    * Fixed bug 52: `<a>` can contain `<div>` per HTML5 rules.
  * 1.1.  Fixed bug that was causing end tags that matched dropped open tags to be mismatched.
    Changed escaping of HTML text nodes to prevent [client-side template systems](docs/client-side-templates.md) from mistakenly finding executable code in sanitized HTML fragments.
  * Migrated from SVN repo on code.google.com to Github.  Following numbers are SVN revision numbers
  * SVN r234.  Cross-licensed under BSD 3 and Apache 2 Licenses.
  * SVN r231.  Fixed bug: `Sanitizers.STYLES.and(...)` dropped `style="..."` attributes.
  * SVN r220.  `allowWithoutAttributes(true)` was being ignored for a subset of elements when policies were ANDED.
  * SVN r218.  Fixed bug: case-sensitivity of URL protocols was ignored when a set of protocols other than the standard set was used.
  * SVN r209.  Reworked `CssSchema` to allow users to extend the default property white-list.
  * SVN r198.  Replaced CSS sanitizer with one that does token-level filtering, and replaces the old CSS lexer that used regular expressions with one that doesn't back-track, or behave quadratically on crafted inputs.
  * SVN r173.  Fixed bug: tag balancer allowed `</p>` to close a table, so rewrote tag balancer to recognize scoping elements per HTML5.
  * SVN r164.  Fixed bug: missing bit in HTML schema led to text in `<option>` elements being elided even when the elements themselves were white-listed.
  * SVN r161.  Fixed bug: `requireRelNoFollowOnLinks()` was implicitly allowing the `a` element.  Changed this to be consistent with document: no elements are allowed that do not appear in a call to `allowElements`.
  * SVN r132.  Add methods to policy builder to specify which elements are allowed to contain text and change default to disallow text in CDATA elements whose content is often not plain text.  If custom element policies that change the element type fail, make sure the policy allows the output element type.
  * SVN r122.  Restrict where text-nodes can validly appear in output per HTML5 rules and changed the tag balancer to do better error recovery on misplaced phrasing content.
  * SVN r114.  Changed rendering to ensure that the output HTML is valid XML when the policy prohibits [HTML raw text & RCDATA](http://www.whatwg.org/specs/web-apps/current-work/multipage/syntax.html#raw-text-elements) elements as is almost always the case.
  * SVN r104.  Changed lexer to treat `<?...>` using the HTML5 bogus comment state grammar which agrees with XML's processing instruction production.  Previously, the token ended at the first `"?>"` or end-of-file instead of the first `">"`.
  * SVN r99.  Fixed problem with URL protocol white-listing that caused legitimate URLs to be rejected.
  * SVN r88.  Cleaned up raw-text tag handling. XMP, LISTING, PLAINTEXT now handled by substitution in the renderer and changed NOSCRIPT and friends so they are treated consistently when elided as when present in output.  Added workaround for IE8 innerHTML wierdness.
  * SVN r83.  Prevent DoS of browsers via extremely deeply nested tags.  In sanitized CSS, allow CSS property `background-color` and `font-size`s specified in `px`.
  * SVN r74.  Added convenient pre-packaged policies in Sanitizers.  Fixed bug in how warnings are reported via the badHtml Handler.
  * SVN r50.  Better handling of supplementary codepoints to avoid UTF-16/UCS-2 confusion in browsers.
  * SVN r48.  Added new HTML5 URL attributes to list used to safeguard URL attributes in `HtmlPolicyBuilder`.
  * SVN r42.  Changed `HtmlSanitizer.sanitize` to allow `null` as a valid value for the HTML snippet.
