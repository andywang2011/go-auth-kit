package password

import "strings"

// Blocklist reports whether a candidate password is on a known-weak list
// (NIST SP 800-63B 5.1.1.2). Implementations must be safe for concurrent use.
type Blocklist interface {
	// Contains reports whether pw must be rejected.
	Contains(pw string) bool
}

type setBlocklist map[string]struct{}

func normalizeBlocked(pw string) string {
	return strings.ToLower(strings.TrimSpace(pw))
}

func (b setBlocklist) Contains(pw string) bool {
	k := normalizeBlocked(pw)
	if k == "" {
		return false
	}
	_, ok := b[k]
	return ok
}

// NewBlocklist builds an in-memory Blocklist. Entries and candidates are
// compared case-insensitively after trimming surrounding spaces; blank entries
// are ignored.
func NewBlocklist(words ...string) Blocklist {
	set := make(setBlocklist, len(words))
	for _, w := range words {
		if k := normalizeBlocked(w); k != "" {
			set[k] = struct{}{}
		}
	}
	return set
}

var commonPasswords = NewBlocklist(commonPasswordList...)

// CommonPasswords returns the built-in list of very common passwords. It is a
// small offline baseline, not a breach corpus; inject a larger list with
// Service.WithBlocklist when needed.
func CommonPasswords() Blocklist { return commonPasswords }

// commonPasswordList holds frequently used passwords (and common admin-style
// variants) that satisfy an 8-character minimum.
var commonPasswordList = []string{
	"password", "password1", "password12", "password123", "password1234", "passw0rd", "p@ssw0rd", "p@ssword",
	"p@ssw0rd1", "pass1234", "password!", "password1!", "password@123", "password#1",
	"12345678", "123456789", "1234567890", "12345678910", "11111111", "00000000", "88888888", "66666666",
	"987654321", "87654321", "123123123", "12341234", "12344321", "123456789a", "1234qwer", "1q2w3e4r",
	"1q2w3e4r5t", "1qaz2wsx", "1qaz@wsx", "qazwsxedc", "zaq12wsx", "q1w2e3r4", "qwertyui", "qwerty12",
	"qwerty123", "qwerty1234", "qwertyuiop", "qwer1234", "asdfghjk", "asdfghjkl", "asdf1234", "zxcvbnm1",
	"zxcvbnm123", "abcd1234", "abc12345", "abc123456", "abcdefgh", "abcdefg1", "a1b2c3d4", "aa123456",
	"admin123", "admin1234", "admin12345", "admin@123", "admin@1234", "admin#123", "administrator",
	"admin888", "admin666", "adminadmin", "root1234", "root@123", "rootroot", "toor1234", "changeme",
	"changeme1", "changeme123", "changeit", "letmein1", "letmein123", "welcome1", "welcome12", "welcome123",
	"welcome@123", "iloveyou", "iloveyou1", "iloveyou123", "sunshine", "princess", "football", "baseball",
	"basketball", "superman", "batman123", "trustno1", "dragon12", "monkey123", "master123", "shadow123",
	"michael1", "jennifer", "jordan23", "charlie1", "hello123", "hello1234", "hunter12", "freedom1",
	"whatever", "starwars", "pokemon1", "access14", "mustang1", "ashley12", "bailey12", "passpass",
	"test1234", "test12345", "testtest", "test@123", "user1234", "guest123", "default1", "demo1234",
	"demo@123", "secret12", "secret123", "secret@123", "mypassword", "mypass123", "my_password", "pa55word",
	"pa$$word", "pa$$w0rd", "p4ssw0rd", "passwort", "senha123", "contrasena", "motdepasse", "wachtwoord",
	"qq123456", "qq1234567", "woaini1314", "woaini520", "5201314520", "a123456789", "a12345678", "a1234567",
	"aa12345678", "zxc12345", "zxcvbnmasdf", "147258369", "159357258", "741852963", "963852741", "1357924680",
	"2468013579", "0987654321", "09876543", "11223344", "112233445", "1122334455", "55555555", "77777777",
	"99999999", "12121212", "123456aa", "123456ab", "123456abc", "1234567a", "123abc123", "abc123abc",
	"google123", "facebook1", "twitter1", "linkedin1", "microsoft", "windows10", "windows11", "ubuntu123",
	"company1", "company123", "summer2024", "summer2025", "summer2026", "winter2024", "winter2025", "winter2026",
	"spring2025", "spring2026", "autumn2025", "autumn2026", "january1", "february1", "monday123", "qwerty@123",
	"qwerty#123", "p@55w0rd", "p@ssw0rd!", "p@ssw0rd123", "pass@123", "pass@1234", "passw0rd1", "passw0rd!",
}
