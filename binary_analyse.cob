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
01 WS-INDEX pic 999 value 1.
01 WS-EOF pic X value "N".

01 WS-FORMAT pic X(20) value "UNKNOWN".
01 WS-EXTENSION pic X(16) value spaces.

01 WS-NAME-LENGTH pic 999 value 0.
01 WS-DOT-POS pic 999 value 0.
01 WS-PATH-POS pic 999 value 0.
01 WS-EXT-LENGTH pic 999 value 0.

01 WS-MATCH-STATUS pic X(25)
    value "NOT CHECKED".

procedure division.

MAIN-PROCEDURE.

    display "================================"
    display "     COBOL BINARY ANALYSER"
    display "================================"

    display "Enter filename: " with no advancing
    accept WS-FILENAME

    move function length(
        function trim(WS-FILENAME)
    ) to WS-NAME-LENGTH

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

    *> EXTRACT FILE EXTENSION

    move 0 to WS-DOT-POS
    move 0 to WS-PATH-POS
    move spaces to WS-EXTENSION

    perform varying WS-INDEX from 1 by 1
        until WS-INDEX > WS-NAME-LENGTH

        if WS-FILENAME(WS-INDEX:1) = "/"
            or WS-FILENAME(WS-INDEX:1) = X"5C"

            move WS-INDEX to WS-PATH-POS

        end-if

        if WS-FILENAME(WS-INDEX:1) = "."
            move WS-INDEX to WS-DOT-POS
        end-if

    end-perform

    if WS-DOT-POS > WS-PATH-POS
        compute WS-EXT-LENGTH =
            WS-NAME-LENGTH - WS-DOT-POS

        if WS-EXT-LENGTH > 0
            and WS-EXT-LENGTH <= 16

            move function upper-case(
                WS-FILENAME(
                    WS-DOT-POS + 1:WS-EXT-LENGTH
                )
            ) to WS-EXTENSION

        end-if
    end-if

    *> DETECT BINARY SIGNATURE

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
            and WS-HEADER(1:4) =
                X"52494646"
            and WS-HEADER(9:4) =
                X"57415645"
            move "WAV" to WS-FORMAT

    end-evaluate

    *> COMPARE EXTENSION WITH DETECTED FORMAT

    evaluate WS-FORMAT

        when "PNG"
            if WS-EXTENSION = "PNG"
                move "MATCH" to WS-MATCH-STATUS
            else
                move "MISMATCH" to WS-MATCH-STATUS
            end-if

        when "JPEG"
            if WS-EXTENSION = "JPG"
                or WS-EXTENSION = "JPEG"
                move "MATCH" to WS-MATCH-STATUS
            else
                move "MISMATCH" to WS-MATCH-STATUS
            end-if

        when "GIF"
            if WS-EXTENSION = "GIF"
                move "MATCH" to WS-MATCH-STATUS
            else
                move "MISMATCH" to WS-MATCH-STATUS
            end-if

        when "PDF"
            if WS-EXTENSION = "PDF"
                move "MATCH" to WS-MATCH-STATUS
            else
                move "MISMATCH" to WS-MATCH-STATUS
            end-if

        when "ZIP"
            if WS-EXTENSION = "ZIP"
                or WS-EXTENSION = "DOCX"
                or WS-EXTENSION = "XLSX"
                or WS-EXTENSION = "PPTX"
                or WS-EXTENSION = "JAR"
                or WS-EXTENSION = "APK"
                or WS-EXTENSION = "ODT"
                or WS-EXTENSION = "ODS"
                or WS-EXTENSION = "ODP"
                move "MATCH" to WS-MATCH-STATUS
            else
                move "MISMATCH" to WS-MATCH-STATUS
            end-if

        when "ELF"
            if WS-EXTENSION = "ELF"
                or WS-EXTENSION = "SO"
                or WS-EXTENSION = "KO"
                move "MATCH" to WS-MATCH-STATUS
            else
                move "MISMATCH" to WS-MATCH-STATUS
            end-if

        when "WINDOWS PE/DOS"
            if WS-EXTENSION = "EXE"
                or WS-EXTENSION = "DLL"
                or WS-EXTENSION = "SYS"
                or WS-EXTENSION = "OCX"
                move "MATCH" to WS-MATCH-STATUS
            else
                move "MISMATCH" to WS-MATCH-STATUS
            end-if

        when "GZIP"
            if WS-EXTENSION = "GZ"
                or WS-EXTENSION = "TGZ"
                move "MATCH" to WS-MATCH-STATUS
            else
                move "MISMATCH" to WS-MATCH-STATUS
            end-if

        when "7-ZIP"
            if WS-EXTENSION = "7Z"
                move "MATCH" to WS-MATCH-STATUS
            else
                move "MISMATCH" to WS-MATCH-STATUS
            end-if

        when "WAV"
            if WS-EXTENSION = "WAV"
                move "MATCH" to WS-MATCH-STATUS
            else
                move "MISMATCH" to WS-MATCH-STATUS
            end-if

        when other
            move "UNVERIFIED" to WS-MATCH-STATUS

    end-evaluate

    *> DISPLAY REPORT

    display " "
    display "================================"
    display "          FILE ANALYSIS"
    display "================================"

    display "Filename: "
        function trim(WS-FILENAME)

    display "Extension: "
        function trim(WS-EXTENSION)

    display "Bytes examined: " WS-BYTES-READ

    display " "
    display "FILE IDENTIFICATION"
    display "--------------------------------"

    display "Detected format: "
        function trim(WS-FORMAT)

    display "Extension status: "
        function trim(WS-MATCH-STATUS)

    *> MISMATCH WARNING

    if WS-MATCH-STATUS = "MISMATCH"

        display " "
        display "!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!"
        display "WARNING: HEADER MISMATCH"
        display "!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!"

        display "File extension: "
            function trim(WS-EXTENSION)

        display "Actual signature: "
            function trim(WS-FORMAT)

        display "Investigate this file."

    end-if

    *> DISPLAY MAGIC BYTES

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
