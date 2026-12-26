package webd

import (
	"fmt"
	"hash/fnv"
	"html"
	"math/rand"
	"strings"
)

var (
	adjectives = []string{"Classic", "Everyday", "Studio", "Trail", "Harbor", "Summit", "Urban", "Field", "Coastal", "Heritage", "Nordic", "Canyon", "Meadow", "Atlas", "Copper", "Linen"}
	products   = []string{"Backpack", "Jacket", "Water Bottle", "Desk Lamp", "Notebook", "Headphones", "Sneakers", "Coffee Grinder", "Wool Scarf", "Phone Case", "Travel Mug", "Sunglasses", "Rain Shell", "Duffel", "Watch", "Blanket"}
	topics     = []string{"release notes", "a field trip", "the new office", "our hiring process", "a postmortem", "the roadmap", "a customer story", "remote work", "an open source project", "the team offsite"}
	taglines   = []string{"Built to last, priced to make sense.", "Good things for everyday people.", "Made carefully, shipped quickly.", "Quality you can feel, prices you can live with."}
)

func rng(name string) *rand.Rand {
	h := fnv.New64a()
	h.Write([]byte(strings.ToLower(name)))
	return rand.New(rand.NewSource(int64(h.Sum64())))
}

// ShopPage renders the shop template for a site. Two shops share all of
// their markup and differ only in words and prices, which is what a
// look-alike on the same e-commerce platform looks like.
func ShopPage(site, path string, extraHead string) string {
	r := rng(site)
	esc := html.EscapeString(site)
	var items strings.Builder
	for i := 0; i < 9; i++ {
		name := adjectives[r.Intn(len(adjectives))] + " " + products[r.Intn(len(products))]
		price := 19 + r.Intn(280)
		fmt.Fprintf(&items, `      <li class="product"><a href="/p/%d"><img src="/img/%d.jpg" alt=""><h3>%s</h3><span class="price">$%d.%02d</span></a></li>
`, 1000+i, 1000+i, html.EscapeString(name), price, r.Intn(100))
	}
	return fmt.Sprintf(`<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>%[1]s | Online Store</title>
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <link rel="stylesheet" href="/static/store.css">
%[5]s</head>
<body>
  <header class="site-header">
    <a class="logo" href="/">%[1]s</a>
    <nav><a href="/shop">Shop</a><a href="/about">About</a><a href="/contact">Contact</a><a href="/cart">Cart (0)</a></nav>
  </header>
  <main>
    <section class="hero">
      <h1>%[1]s</h1>
      <p>%[2]s</p>
      <a class="button" href="/shop">Browse the collection</a>
    </section>
    <ul class="products">
%[3]s    </ul>
  </main>
  <footer>
    <p>&copy; 2026 %[1]s. All rights reserved. Page: %[4]s</p>
  </footer>
</body>
</html>
`, esc, taglines[r.Intn(len(taglines))], items.String(), html.EscapeString(path), extraHead)
}

// BlogPage renders an unrelated site with different markup altogether.
func BlogPage(site string) string {
	r := rng(site)
	esc := html.EscapeString(site)
	var posts strings.Builder
	for i := 0; i < 5; i++ {
		fmt.Fprintf(&posts, "<article><h2>Notes on %s</h2><p>Posted %d days ago</p></article>\n", topics[r.Intn(len(topics))], 1+r.Intn(60))
	}
	return fmt.Sprintf(`<!doctype html><html><head><title>%s blog</title></head><body><div id="wrap"><h1>%s engineering blog</h1>%s</div></body></html>
`, esc, esc, posts.String())
}

const defaultPage = `<!DOCTYPE html>
<html>
<head>
<title>Welcome to nginx!</title>
</head>
<body>
<h1>Welcome to nginx!</h1>
<p>If you see this page, the nginx web server is successfully installed and
working. Further configuration is required.</p>
<p><em>Thank you for using nginx.</em></p>
</body>
</html>
`

func notFoundPage(site string) string {
	return fmt.Sprintf("<!DOCTYPE html><html><head><title>Not found | %s</title></head><body><h1>Page not found</h1></body></html>\n", html.EscapeString(site))
}
