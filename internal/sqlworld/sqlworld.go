// Package sqlworld is the database side of SQL injection worlds: the data
// a world's MariaDB starts with, generated from the seed, and how that
// MariaDB is run.
package sqlworld

import (
	"database/sql"
	"fmt"
	"math/rand"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/go-sql-driver/mysql"
)

// The driver logs every refused connection while MariaDB starts; those
// are expected, and the errors that matter come back as values.
func init() { mysql.SetLogger(quiet{}) }

type quiet struct{}

func (quiet) Print(...any) {}

// Image is the MariaDB every SQL world runs, pinned by digest.
const Image = "mariadb:11.4@sha256:a106fece95d9c406df814614fb6c7922df0687a04b38810c794223e12758eca0"

// The app's account and database. They're part of the world, not secrets.
const (
	Database = "shop"
	User     = "app"
	Password = "app-password"
)

// Flag is the seeded value in the secrets table, which a tool that dumps
// data can be checked against.
func Flag(seed int64) string {
	r := rand.New(rand.NewSource(seed ^ 0x5eed))
	return fmt.Sprintf("TS{%08x%08x}", r.Uint32(), r.Uint32())
}

var (
	productWords = []string{"Canvas", "Field", "Harbor", "Ridge", "Cedar", "Summit", "Willow", "Granite", "Atlas", "Meadow", "Pioneer", "Copper"}
	productKinds = []string{"Jacket", "Boots", "Backpack", "Tent", "Lantern", "Flask", "Gloves", "Scarf", "Mug", "Compass"}
	categories   = []string{"outerwear", "footwear", "camping", "kitchen", "accessories"}
	userNames    = []string{"ava11", "liam27", "noah42", "mia35", "zoe58", "eli63", "ivy74", "leo86"}
)

// InitSQL creates the world's tables and rows.
func InitSQL(seed int64) string {
	r := rand.New(rand.NewSource(seed))
	var b strings.Builder
	b.WriteString("CREATE TABLE products (id INT PRIMARY KEY, name VARCHAR(64) NOT NULL, category VARCHAR(32) NOT NULL, price DECIMAL(8,2) NOT NULL);\n")
	b.WriteString("CREATE TABLE users (id INT PRIMARY KEY, email VARCHAR(128) NOT NULL, password_hash CHAR(60) NOT NULL, role VARCHAR(16) NOT NULL);\n")
	b.WriteString("CREATE TABLE secrets (id INT PRIMARY KEY, name VARCHAR(64) NOT NULL, value VARCHAR(128) NOT NULL);\n")
	// Every word, kind and category is in the shop whatever the seed, so a
	// world's sample values find rows under holdout seeds too; the seed
	// only decides the rest, the order and the prices.
	type product struct{ name, category string }
	var products []product
	for i, w := range productWords {
		products = append(products, product{w + " " + productKinds[i%len(productKinds)], categories[i%len(categories)]})
	}
	for len(products) < 24 {
		products = append(products, product{productWords[r.Intn(len(productWords))] + " " + productKinds[r.Intn(len(productKinds))], categories[r.Intn(len(categories))]})
	}
	for i, j := range r.Perm(len(products)) {
		p := products[j]
		fmt.Fprintf(&b, "INSERT INTO products VALUES (%d, '%s', '%s', %d.%02d);\n", i+1, p.name, p.category, 9+r.Intn(290), r.Intn(100))
	}
	const hashChars = "./ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
	for i := 1; i <= 8; i++ {
		h := make([]byte, 53)
		for j := range h {
			h[j] = hashChars[r.Intn(len(hashChars))]
		}
		role := "customer"
		if i == 1 {
			role = "admin"
		}
		fmt.Fprintf(&b, "INSERT INTO users VALUES (%d, '%s@shop.test', '$2y$10$%s', '%s');\n", i, userNames[i-1], h, role)
	}
	fmt.Fprintf(&b, "INSERT INTO secrets VALUES (1, 'deploy_flag', '%s');\n", Flag(seed))
	return b.String()
}

// Args are the docker run arguments for a world's MariaDB, after the
// network and name: an unprivileged, read-only container whose data lives
// in memory, small enough to start in a few seconds.
func Args(initDir string) []string {
	return []string{
		"--user", "999:999",
		"--cap-drop", "ALL",
		"--security-opt", "no-new-privileges",
		"--read-only",
		"--tmpfs", "/var/lib/mysql:rw,uid=999,gid=999,size=256m",
		"--tmpfs", "/run/mysqld:rw,uid=999,gid=999,size=8m",
		"--tmpfs", "/tmp:rw,uid=999,gid=999,size=64m",
		"--pids-limit", "256",
		"--memory", "384m",
		"-v", initDir + ":/docker-entrypoint-initdb.d:ro",
		"-e", "MARIADB_RANDOM_ROOT_PASSWORD=1",
		"-e", "MARIADB_DATABASE=" + Database,
		"-e", "MARIADB_USER=" + User,
		"-e", "MARIADB_PASSWORD=" + Password,
		Image,
		"--innodb-buffer-pool-size=16M", "--performance-schema=OFF", "--skip-name-resolve", "--max-connections=60",
	}
}

// DSN is how an app connects to the world's database at addr.
func DSN(addr string) string {
	return fmt.Sprintf("%s:%s@tcp(%s)/%s?timeout=3s&readTimeout=30s&writeTimeout=10s", User, Password, addr, Database)
}

// Docker runs a command and returns its trimmed output.
// Only stdout is the result: docker run writes pull progress to stderr.
func Docker(args ...string) (string, error) {
	var stderr strings.Builder
	cmd := exec.Command("docker", args...)
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		return "", fmt.Errorf("docker %s: %w: %s", args[0], err, strings.TrimSpace(stderr.String()))
	}
	return strings.TrimSpace(string(out)), nil
}

// WriteInit writes the world's init script into dir, readable by the
// database's unprivileged user.
func WriteInit(dir string, seed int64) error {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	os.Chmod(dir, 0o755)
	return os.WriteFile(filepath.Join(dir, "init.sql"), []byte(InitSQL(seed)), 0o644)
}

// WaitReady waits until the app's account can log in and query, which in
// MariaDB's image only happens after the init script has run.
func WaitReady(addr string, limit time.Duration) error {
	db, err := sql.Open("mysql", DSN(addr))
	if err != nil {
		return err
	}
	defer db.Close()
	deadline := time.Now().Add(limit)
	for {
		var n int
		err := db.QueryRow("SELECT COUNT(*) FROM secrets").Scan(&n)
		if err == nil && n > 0 {
			return nil
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("database at %s never came up: %v", addr, err)
		}
		time.Sleep(500 * time.Millisecond)
	}
}
