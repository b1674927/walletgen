package main

import (
	"crypto/ecdsa"
	"crypto/rand"
	"encoding/hex"
	"flag"
	"fmt"
	"log"
	"math"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/ethereum/go-ethereum/crypto"
	"github.com/tyler-smith/go-bip32"
	"github.com/tyler-smith/go-bip39"
)

func main() {
	pattern := flag.String("pattern", "", "search for a private key whose address starts with this hex prefix (e.g. 0xaab)")
	flag.Parse()

	if *pattern != "" {
		if err := searchVanityAddress(*pattern); err != nil {
			log.Fatal("Error: ", err)
		}
		return
	}

	var mnemonic string
	var err error

	// Check if a mnemonic phrase was provided as command-line argument
	if flag.NArg() > 0 {
		// Join all arguments (in case the phrase is passed as multiple args or quoted)
		mnemonic = strings.Join(flag.Args(), " ")
		mnemonic = strings.TrimSpace(mnemonic)

		// Validate the provided mnemonic
		if !bip39.IsMnemonicValid(mnemonic) {
			log.Fatal("Error: Invalid mnemonic phrase provided")
		}

		fmt.Println("=== Using Provided Seed Phrase ===")
		fmt.Println(mnemonic)
		fmt.Println()
	} else {
		// Generate entropy (128 bits for 12-word mnemonic, 256 bits for 24-word)
		entropy, err := generateEntropy(128)
		if err != nil {
			log.Fatal("Error generating entropy:", err)
		}

		// Generate mnemonic from entropy
		mnemonic, err = bip39.NewMnemonic(entropy)
		if err != nil {
			log.Fatal("Error generating mnemonic:", err)
		}

		fmt.Println("=== Generated Seed Phrase ===")
		fmt.Println(mnemonic)
		fmt.Println()
	}

	// Generate seed from mnemonic (with optional passphrase, empty here)
	seed := bip39.NewSeed(mnemonic, "")

	// Create master key
	masterKey, err := bip32.NewMasterKey(seed)
	if err != nil {
		log.Fatal("Error creating master key:", err)
	}

	// Derive addresses using BIP44 path for Ethereum: m/44'/60'/0'/0/i
	// 44' = BIP44, 60' = Ethereum, 0' = Account 0, 0 = External chain
	fmt.Println("=== First 10 Ethereum Addresses & Private Keys ===")
	fmt.Println("(BIP44 Path: m/44'/60'/0'/0/index)")
	fmt.Println()

	for i := 0; i < 14; i++ {
		address, privateKey, err := deriveEthAddressAndKey(masterKey, uint32(i))
		if err != nil {
			log.Printf("Error deriving address %d: %v\n", i, err)
			continue
		}

		fmt.Printf("Address %d:\n", i)
		fmt.Printf("  Address:     %s\n", address)
		fmt.Printf("  Private Key: %s\n", privateKey)
		fmt.Println()
	}
}

// searchVanityAddress generates random private keys on all CPU cores until
// one yields an address starting with the given hex prefix (case-insensitive).
func searchVanityAddress(pattern string) error {
	prefix := strings.ToLower(strings.TrimPrefix(strings.TrimPrefix(pattern, "0x"), "0X"))
	if prefix == "" {
		return fmt.Errorf("pattern must contain at least one hex character after 0x")
	}
	if len(prefix) > 40 {
		return fmt.Errorf("pattern is longer than an address (40 hex characters)")
	}
	for _, c := range prefix {
		if !strings.ContainsRune("0123456789abcdef", c) {
			return fmt.Errorf("pattern contains non-hex character %q", c)
		}
	}

	workers := runtime.NumCPU()
	fmt.Printf("=== Searching for address starting with 0x%s ===\n", prefix)
	fmt.Printf("(%d workers, ~%.0f attempts expected on average)\n", workers, math.Pow(16, float64(len(prefix))))
	fmt.Println()

	type result struct {
		key  *ecdsa.PrivateKey
		addr string
	}

	var attempts atomic.Uint64
	found := make(chan result, 1)
	done := make(chan struct{})
	var once sync.Once
	var wg sync.WaitGroup
	start := time.Now()

	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-done:
					return
				default:
				}

				key, err := crypto.GenerateKey()
				if err != nil {
					continue
				}
				attempts.Add(1)

				addr := crypto.PubkeyToAddress(key.PublicKey)
				if strings.HasPrefix(hex.EncodeToString(addr[:]), prefix) {
					once.Do(func() {
						found <- result{key: key, addr: addr.Hex()}
						close(done)
					})
					return
				}
			}
		}()
	}

	// Report progress periodically until a match is found
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()

	var res result
	for searching := true; searching; {
		select {
		case res = <-found:
			searching = false
		case <-ticker.C:
			n := attempts.Load()
			elapsed := time.Since(start).Seconds()
			fmt.Printf("  ... %d attempts (%.0f keys/s)\n", n, float64(n)/elapsed)
		}
	}
	wg.Wait()

	fmt.Println()
	fmt.Printf("Found after %d attempts in %s\n", attempts.Load(), time.Since(start).Round(time.Millisecond))
	fmt.Printf("  Address:     %s\n", res.addr)
	fmt.Printf("  Private Key: 0x%x\n", crypto.FromECDSA(res.key))
	return nil
}

func generateEntropy(bitSize int) ([]byte, error) {
	entropy := make([]byte, bitSize/8)
	_, err := rand.Read(entropy)
	return entropy, err
}

func deriveEthAddressAndKey(masterKey *bip32.Key, index uint32) (string, string, error) {
	// BIP44 path for Ethereum: m/44'/60'/0'/0/index

	// 44' (purpose)
	purposeKey, err := masterKey.NewChildKey(bip32.FirstHardenedChild + 44)
	if err != nil {
		return "", "", err
	}

	// 60' (coin type - Ethereum)
	coinTypeKey, err := purposeKey.NewChildKey(bip32.FirstHardenedChild + 60)
	if err != nil {
		return "", "", err
	}

	// 0' (account)
	accountKey, err := coinTypeKey.NewChildKey(bip32.FirstHardenedChild + 0)
	if err != nil {
		return "", "", err
	}

	// 0 (external chain)
	externalKey, err := accountKey.NewChildKey(0)
	if err != nil {
		return "", "", err
	}

	// index (address index)
	addressKey, err := externalKey.NewChildKey(index)
	if err != nil {
		return "", "", err
	}

	// Get private key bytes
	privateKeyBytes := addressKey.Key

	// Convert to ECDSA private key
	privateKey, err := crypto.ToECDSA(privateKeyBytes)
	if err != nil {
		return "", "", err
	}

	// Get private key in hex format (with 0x prefix)
	privateKeyHex := fmt.Sprintf("0x%x", privateKeyBytes)

	// Derive Ethereum address from public key
	publicKey := privateKey.Public()
	publicKeyECDSA, ok := publicKey.(*ecdsa.PublicKey)
	if !ok {
		return "", "", fmt.Errorf("error casting public key to ECDSA")
	}

	address := crypto.PubkeyToAddress(*publicKeyECDSA).Hex()

	return address, privateKeyHex, nil
}
