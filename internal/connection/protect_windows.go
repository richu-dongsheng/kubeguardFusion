//go:build windows

package connection

import (
	"bytes"
	"errors"
	"os"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

func protect(data []byte, encrypt bool) ([]byte, error) {
	in := windows.DataBlob{Size: uint32(len(data)), Data: unsafe.SliceData(data)}
	var out windows.DataBlob
	var err error
	if encrypt {
		err = windows.CryptProtectData(&in, nil, nil, 0, nil, windows.CRYPTPROTECT_UI_FORBIDDEN, &out)
	} else {
		err = windows.CryptUnprotectData(&in, nil, nil, 0, nil, windows.CRYPTPROTECT_UI_FORBIDDEN, &out)
	}
	if err != nil {
		return nil, ErrStorage
	}
	defer windows.LocalFree(windows.Handle(uintptr(unsafe.Pointer(out.Data))))
	dataOut := unsafe.Slice(out.Data, out.Size)
	result := bytes.Clone(dataOut)
	clear(dataOut)
	return result, nil
}

func replaceFile(from, to string) error {
	src, err := windows.UTF16PtrFromString(from)
	if err != nil {
		return err
	}
	dst, err := windows.UTF16PtrFromString(to)
	if err != nil {
		return err
	}
	canRetryUntil := time.Now().Add(500 * time.Millisecond)
	for {
		err := windows.MoveFileEx(src, dst, windows.MOVEFILE_REPLACE_EXISTING|windows.MOVEFILE_WRITE_THROUGH)
		// Windows readers and antivirus scanners can temporarily hold the
		// destination without FILE_SHARE_DELETE. Keep the old file intact
		// until the atomically replaced file can be published.
		if (!errors.Is(err, windows.ERROR_SHARING_VIOLATION) &&
			!errors.Is(err, windows.ERROR_ACCESS_DENIED)) || !time.Now().Before(canRetryUntil) {
			return err
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func privateDirectory(path string) error {
	if err := os.MkdirAll(path, 0700); err != nil {
		return ErrStorage
	}
	token := windows.GetCurrentProcessToken()
	user, err := token.GetTokenUser()
	if err != nil {
		return ErrStorage
	}
	desc, err := windows.SecurityDescriptorFromString("D:P(A;OICI;FA;;;" + user.User.Sid.String() + ")")
	if err != nil {
		return ErrStorage
	}
	dacl, _, err := desc.DACL()
	if err != nil {
		return ErrStorage
	}
	if err := windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, dacl, nil); err != nil {
		return ErrStorage
	}
	return nil
}
