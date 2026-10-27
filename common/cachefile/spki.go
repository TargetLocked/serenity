package cachefile

import (
	"bytes"
	"encoding/binary"
	"time"

	"github.com/sagernet/bbolt"
)

const spkiVersion = 1

type SPKI struct {
	Hash    []byte
	Expires time.Time
}

func (c *CacheFile) LoadSPKIs() map[string]SPKI {
	spkis := make(map[string]SPKI)
	_ = c.DB.View(func(tx *bbolt.Tx) error {
		bucket := tx.Bucket(bucketSPKI)
		if bucket == nil {
			return nil
		}
		return bucket.ForEach(func(key, value []byte) error {
			if len(value) < 9 || value[0] != spkiVersion {
				return nil
			}
			spkis[string(key)] = SPKI{
				Hash:    bytes.Clone(value[9:]),
				Expires: time.Unix(int64(binary.BigEndian.Uint64(value[1:9])), 0),
			}
			return nil
		})
	})
	return spkis
}

func (c *CacheFile) StoreSPKI(key string, spki SPKI) error {
	value := make([]byte, 9, 9+len(spki.Hash))
	value[0] = spkiVersion
	binary.BigEndian.PutUint64(value[1:9], uint64(spki.Expires.Unix()))
	value = append(value, spki.Hash...)
	return c.DB.Batch(func(tx *bbolt.Tx) error {
		bucket, err := tx.CreateBucketIfNotExists(bucketSPKI)
		if err != nil {
			return err
		}
		return bucket.Put([]byte(key), value)
	})
}

func (c *CacheFile) DeleteSPKIs(keys []string) error {
	return c.DB.Batch(func(tx *bbolt.Tx) error {
		bucket := tx.Bucket(bucketSPKI)
		if bucket == nil {
			return nil
		}
		for _, key := range keys {
			err := bucket.Delete([]byte(key))
			if err != nil {
				return err
			}
		}
		return nil
	})
}
