identification division.
program-id. BINARY-ANALYSER.

environment division.
input-output section.

file-control.
    select INPUT-FILE
        assign to WS-FILENAME
        organization is sequential
        access mode is sequential
        file status is WS-FILE-STATUS.

data division.

file section.

fd INPUT-FILE
    recording mode is F
    record contains 1 characters.

01 INPUT-BYTE pic X.

working-storage section.

01 WS-FILENAME pic X(256).
01 WS-FILE-STATUS pic XX.

01 WS-HEADER pic X(12).
01 WS-BYTES-READ pic 99 value 0.
01 WS-INDEX pic 99 value 1.
01 WS-EOF pic X value "N".

01 WS-FORMAT pic X(20) value "UNKNOWN".
01 WS-EXTENSION pic X(10) value spaces.

procedure division.

MAIN-PROCEDURE.

    display "================================"
    display "     COBOL BINARY ANALYSER"
    display "================================"

    display "Enter filename: " with no advancing
    accept WS-FILENAME

    display " "
    display "Attempting to open: "
        function trim(WS-FILENAME)

    open input INPUT-FILE

    if WS-FILE-STATUS not = "00"
        display "ERROR: Unable to open file."
        display "File status: " WS-FILE-STATUS
        stop run
    end-if

    move LOW-VALUES to WS-HEADER

    perform varying WS-INDEX from 1 by 1
        until WS-INDEX > 12 or WS-EOF = "Y"

        read INPUT-FILE
            at end
                move "Y" to WS-EOF
            not at end
                move INPUT-BYTE to
                    WS-HEADER(WS-INDEX:1)
                add 1 to WS-BYTES-READ
        end-read

    end-perform

    close INPUT-FILE

    display " "
    display "================================"
    display "          FILE ANALYSIS"
    display "================================"

    display "Bytes examined: " WS-BYTES-READ

    evaluate true

        when WS-BYTES-READ >= 8
            and WS-HEADER(1:8) =
                X"89504E470D0A1A0A"
            move "PNG" to WS-FORMAT

        when WS-BYTES-READ >= 3
            and WS-HEADER(1:3) =
                X"FFD8FF"
            move "JPEG" to WS-FORMAT

        when WS-BYTES-READ >= 4
            and WS-HEADER(1:4) =
                X"47494638"
            move "GIF" to WS-FORMAT

        when WS-BYTES-READ >= 4
            and WS-HEADER(1:4) =
                X"25504446"
            move "PDF" to WS-FORMAT

        when WS-BYTES-READ >= 4
            and WS-HEADER(1:4) =
                X"504B0304"
            move "ZIP" to WS-FORMAT

        when WS-BYTES-READ >= 4
            and WS-HEADER(1:4) =
                X"7F454C46"
            move "ELF" to WS-FORMAT

        when WS-BYTES-READ >= 2
            and WS-HEADER(1:2) =
                X"4D5A"
            move "WINDOWS PE/DOS" to WS-FORMAT

        when WS-BYTES-READ >= 2
            and WS-HEADER(1:2) =
                X"1F8B"
            move "GZIP" to WS-FORMAT

        when WS-BYTES-READ >= 6
            and WS-HEADER(1:6) =
                X"377ABCAF271C"
            move "7-ZIP" to WS-FORMAT

        when WS-BYTES-READ >= 12
            and WS-HEADER(9:4) =
                X"57415645"
            move "WAV" to WS-FORMAT

    end-evaluate

    display "Detected format: "
        function trim(WS-FORMAT)

    display " "
    display "MAGIC BYTES"
    display "--------------------------------"

    perform varying WS-INDEX from 1 by 1
        until WS-INDEX > WS-BYTES-READ

        display function hex-of(
            WS-HEADER(WS-INDEX:1)
        ) with no advancing

        display " " with no advancing

    end-perform

    display " "
    display "--------------------------------"

    if WS-FORMAT = "UNKNOWN"
        display "No recognised signature found."
    else
        display "File signature recognised."
    end-if

    display "Analysis complete."

    stop run.
