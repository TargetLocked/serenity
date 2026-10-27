// Package clone copies option structs that processed subscriptions share with rendered profiles.
package clone

import "reflect"

// Pointer returns a pointer to a shallow copy of the value that value points to.
// Values other than non-nil pointers are returned as is.
func Pointer(value any) any {
	reflectValue := reflect.ValueOf(value)
	if reflectValue.Kind() != reflect.Pointer || reflectValue.IsNil() {
		return value
	}
	cloned := reflect.New(reflectValue.Elem().Type())
	cloned.Elem().Set(reflectValue.Elem())
	return cloned.Interface()
}
