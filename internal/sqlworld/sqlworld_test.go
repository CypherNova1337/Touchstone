package sqlworld

import (
	"strings"
	"testing"
)

// Worlds pick sample values from the shop's data, so every name a world
// can use has to be there whatever the seed, holdout seeds included.
func TestShopDataDoesNotDependOnTheSeed(t *testing.T) {
	for seed := int64(0); seed < 1000; seed++ {
		sql := InitSQL(seed * 7919)
		for _, list := range [][]string{productWords, productKinds, categories} {
			for _, v := range list {
				if !strings.Contains(sql, v) {
					t.Fatalf("seed %d: no %q in the shop", seed, v)
				}
			}
		}
		for _, u := range userNames {
			if !strings.Contains(sql, "'"+u+"@shop.test'") {
				t.Fatalf("seed %d: no user %s", seed, u)
			}
		}
		if strings.Count(sql, "INSERT INTO products") != 24 || !strings.Contains(sql, Flag(seed*7919)) {
			t.Fatalf("seed %d: wrong shape", seed)
		}
	}
}
